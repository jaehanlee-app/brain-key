import datetime as dt
import getpass
import tempfile
import os
import re
import sqlite3
import warnings
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

warnings.simplefilter("error", getpass.GetPassWarning)


def require(test):
    if not test:
        raise ValueError()


def label(name):
    require(re.fullmatch(r"[A-Z][A-Z0-9_]{0,95}", name))
    require(not name.startswith(("LD_", "DYLD_", "PYTHON", "BASH_", "GIT_", "NODE_")))
    require(name.endswith(("_KEY", "_TOKEN", "_SECRET", "_PASSWORD", "_ID", "_PW")))
    return name


def private_dir(root):
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(root.is_dir() and not root.is_symlink())
    if os.name == "posix":
        require(root.stat().st_uid == os.getuid() and root.stat().st_mode & 0o077 == 0)


def exclusive(path, data):
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as f:
        f.write(data)


def seal(key, value, context):
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, value, context)


def unseal(key, value, context):
    return AESGCM(key).decrypt(value[:12], value[12:], context)


def derive(password, salt):
    return Scrypt(salt=salt, length=32, n=2**16, r=8, p=1).derive(password.encode())


def init(path, password):
    require(len(password) >= 16)
    salt, key = os.urandom(16), os.urandom(32)
    wrapped = seal(derive(password, salt), key, b"brain-key-v1")
    exclusive(path, b"")
    db = connect(path)
    with db:
        db.executescript("""
        CREATE TABLE master(salt BLOB, wrapped BLOB);
        CREATE TABLE items(name TEXT PRIMARY KEY, expiry TEXT, data BLOB);
        CREATE TABLE devices(id TEXT PRIMARY KEY, fp TEXT UNIQUE, pem TEXT, active INTEGER);
        CREATE TABLE grants(id TEXT,name TEXT,PRIMARY KEY(id,name));
        CREATE TABLE audit(at TEXT DEFAULT CURRENT_TIMESTAMP,actor TEXT,action TEXT,name TEXT);
        """)
        db.execute("INSERT INTO master VALUES(?,?)", (salt, wrapped))
    db.close()


def private_file(path):
    require(path.is_file() and not path.is_symlink())
    if os.name == "posix":
        require(path.stat().st_uid == os.getuid() and path.stat().st_mode & 0o077 == 0)


def connect(path):
    private_file(path)
    db = sqlite3.connect(path.as_uri() + "?mode=rw", uri=True)
    db.execute("PRAGMA trusted_schema=OFF")
    return db


def unlock(db, password):
    salt, wrapped = db.execute("SELECT * FROM master").fetchone()
    return unseal(derive(password, salt), wrapped, b"brain-key-v1")


def log(db, actor, action, name):
    db.execute("INSERT INTO audit(actor,action,name) VALUES(?,?,?)", (actor, action, name))


def put(db, key, name, value, expiry="", rotate=False):
    label(name)
    require(value and "\0" not in value and len(value.encode()) <= 16384)
    if expiry:
        require(dt.date.fromisoformat(expiry).isoformat() == expiry)
    with db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT expiry FROM items WHERE name=?", (name,)).fetchone()
        require(bool(row) == rotate)
        if row and not expiry:
            expiry = row[0]
        data = seal(key, value.encode(), (name + ":" + expiry).encode())
        db.execute("INSERT OR REPLACE INTO items VALUES(?,?,?)", (name, expiry, data))
        log(db, "local", "rotate" if rotate else "add", name)


def enroll(db, device, pem):
    require(re.fullmatch("[a-z][a-z0-9-]{0,39}", device))
    cert, = x509.load_pem_x509_certificates(pem)
    from cryptography.hazmat.primitives import hashes, serialization
    require(not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    with db:
        db.execute("INSERT INTO devices VALUES(?,?,?,1)",
                   (device, cert.fingerprint(hashes.SHA256()).hex(),
                    cert.public_bytes(serialization.Encoding.PEM).decode()))
        log(db, "local", "enroll", device)


def change(db, action, device, name):
    with db:
        db.execute("BEGIN IMMEDIATE")
        if action == "revoke":
            require(db.execute("DELETE FROM items WHERE name=?", (name,)).rowcount)
            db.execute("DELETE FROM grants WHERE name=?", (name,))
        elif action == "disable":
            require(db.execute("UPDATE devices SET active=0 WHERE id=?", (device,)).rowcount)
            db.execute("DELETE FROM grants WHERE id=?", (device,))
        elif action == "grant":
            require(db.execute("SELECT 1 FROM devices WHERE active=1 AND id=?", (device,)).fetchone())
            require(db.execute("SELECT 1 FROM items WHERE name=?", (name,)).fetchone())
            db.execute("INSERT INTO grants VALUES(?,?)", (device, name))
        else:
            require(action == "deny")
            require(db.execute("DELETE FROM grants WHERE id=? AND name=?", (device, name)).rowcount)
        log(db, "local", action, device + "/" + name)


def fetch(db, key, fp, names):
    require(isinstance(names, list) and 1 <= len(names) <= 16)
    names = [label(n) for n in names]
    with db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT id FROM devices WHERE fp=? AND active=1", (fp,)).fetchone()
        result = {}
        for name in names:
            item = db.execute("""SELECT expiry,data FROM items JOIN grants USING(name)
                                 WHERE id=? AND name=?""", (row[0], name)).fetchone() if row else None
            if not item or (item[0] and dt.date.today().isoformat() >= item[0]):
                log(db, row[0] if row else fp, "denied", name)
                return None
            result[name] = unseal(key, item[1], (name + ":" + item[0]).encode()).decode()
        log(db, row[0], "issued", ",".join(names))
        return result


def backup(db, path):
    with tempfile.TemporaryDirectory(dir=path.parent) as folder:
        tmp = Path(folder) / "snapshot"
        exclusive(tmp, b"")
        dest = connect(tmp)
        try:
            db.backup(dest)
            with dest:
                dest.execute("DELETE FROM grants")
                dest.execute("DELETE FROM devices")
            dest.execute("VACUUM")
        finally:
            dest.close()
        os.link(tmp, path)
