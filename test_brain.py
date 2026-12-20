import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from cryptography.exceptions import InvalidTag
import transport as t
import vault as v


class Test(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = root = Path(tmp.name).resolve()
        self.path = root / "vault.db"
        self.pw = "demo-only-" + os.urandom(12).hex()
        v.init(self.path, self.pw)
        self.db = db = v.connect(self.path)
        self.addCleanup(db.close)
        self.key = v.unlock(db, self.pw)
        self.host = "127.0.0.1"
        t.identity(root, self.host)
        t.identity(root)
        shutil.copy(root/"server.pem", root/"trusted-server.pem")
        v.enroll(db, "demo", (root/"client.pem").read_bytes())
        v.put(db, self.key, "TEST_KEY", "dummy-only-first")
        self.srv = t.server(root, self.path, db, self.key, self.host, 0)
        self.port = self.srv.server_port
        thread = threading.Thread(target=self.srv.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)

    def read(self):
        return t.request(self.root, self.host, self.port, ["TEST_KEY"])["TEST_KEY"]

    def change(self, action):
        v.change(self.db, action, "demo", "TEST_KEY")

    def test_permissions(self):
        with self.assertRaises(ValueError):
            self.read()
        self.change("grant")
        self.assertEqual(self.read(), "dummy-only-first")
        self.change("deny")
        with self.assertRaises(ValueError):
            self.read()
        self.change("grant")
        self.change("disable")
        with self.assertRaises(ValueError):
            self.read()

    def test_rotation(self):
        self.change("grant")
        v.put(self.db, self.key, "TEST_KEY", "dummy-only-next", rotate=True)
        self.assertEqual(self.read(), "dummy-only-next")
        self.change("revoke")
        with self.assertRaises(ValueError):
            self.read()
        self.assertNotIn(b"dummy-only", self.path.read_bytes())

    def test_expired(self):
        self.change("grant")
        v.put(self.db, self.key, "TEST_KEY", "dummy", "2020-01-01", True)
        with self.assertRaises(ValueError):
            self.read()

    def test_unknown_device(self):
        other = self.root/"other"
        v.private_dir(other)
        t.identity(other)
        shutil.copy(self.root/"server.pem", other/"trusted-server.pem")
        with self.assertRaises((ssl.SSLError, ConnectionError)):
            t.request(other, self.host, self.port, ["TEST_KEY"])

    def test_cli(self):
        self.change("grant")
        proc = subprocess.run([sys.executable, "brain-key", "--home", str(self.root),
             "run","--host",self.host,"--port",str(self.port),"--key","TEST_KEY","--",
             sys.executable,"-c",'import os,sys; sys.exit(os.getenv("TEST_KEY")!="dummy-only-first" or "UNRELATED_TOKEN" in os.environ)'],
             env={**os.environ,"UNRELATED_TOKEN":"mock"}, capture_output=True)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout+proc.stderr, b"")

    def test_recovery(self):
        self.change("grant")
        dest = self.root/"backup.db"
        v.backup(self.db, dest)
        with self.assertRaises(FileExistsError):
            v.backup(self.db, dest)
        backup = v.connect(dest)
        self.addCleanup(backup.close)
        with self.assertRaises(InvalidTag):
            v.unlock(backup, "wrong")
        key = v.unlock(backup, self.pw)
        self.assertFalse(backup.execute("SELECT * FROM devices").fetchall())
        self.assertFalse(backup.execute("SELECT * FROM grants").fetchall())
        blob = backup.execute("SELECT data FROM items").fetchone()[0]
        self.assertEqual(v.unseal(key, blob, b"TEST_KEY:"), b"dummy-only-first")

    def test_modified_expiry(self):
        self.change("grant")
        with self.db:
            self.db.execute("UPDATE items SET expiry='2099-01-01'")
        with self.assertRaises(ValueError):
            self.read()

    def test_wrong_server(self):
        other = self.root / "other"
        v.private_dir(other)
        t.identity(other, self.host)
        shutil.copy(other / "server.pem", self.root / "trusted-server.pem")
        self.change("grant")
        with self.assertRaises(ssl.SSLError):
            self.read()

    @unittest.skipUnless(os.name == "posix", "POSIX file permissions")
    def test_private_key_mode(self):
        (self.root / "client.key").chmod(0o644)
        self.change("grant")
        with self.assertRaises(ValueError):
            self.read()

    def test_partial_permission(self):
        self.change("grant")
        v.put(self.db, self.key, "SECOND_KEY", "other-dummy")
        with self.assertRaises(ValueError):
            t.request(self.root, self.host, self.port, ["TEST_KEY", "SECOND_KEY"])

    def test_restrictions(self):
        for name in ["PATH","LD_PRELOAD","RUBYOPT","PERL5OPT","PYTHON_KEY","bad-name"]:
            with self.assertRaises(ValueError):
                v.label(name)
        with self.assertRaises(ValueError):
            t.address("0.0.0.0")
