import datetime as dt
import hashlib
import http.client
import http.server
import ipaddress
import json
import ssl
import threading
from contextlib import closing

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID as Usage, NameOID

import vault as v


def address(host):
    ip = ipaddress.IPv4Address(host)
    v.require(ip.is_loopback or ip in ipaddress.ip_network("100.64.0.0/10"))
    return ip


def identity(root, host=None):
    kind = "server" if host else "client"
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, kind)])
    now = dt.datetime.now(dt.timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - dt.timedelta(minutes=5))
               .not_valid_after(now + dt.timedelta(days=365))
               .add_extension(x509.BasicConstraints(False, None), True)
               .add_extension(x509.ExtendedKeyUsage([Usage.SERVER_AUTH if host else Usage.CLIENT_AUTH]), False))
    if host:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.IPAddress(address(host))]), False)
    cert = builder.sign(key, hashes.SHA256())
    v.require(not (root / (kind + ".pem")).exists())
    v.exclusive(root / (kind + ".key"), key.private_bytes(
        ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
    v.exclusive(root / (kind + ".pem"), cert.public_bytes(ser.Encoding.PEM))
    return cert.fingerprint(hashes.SHA256()).hex()


def context(root, server):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    kind = "server" if server else "client"
    v.private_file(root / (kind + ".key"))
    ctx.load_cert_chain(root / (kind + ".pem"), root / (kind + ".key"))
    return ctx


class Handler(http.server.BaseHTTPRequestHandler):
    timeout = 6

    def log_message(self, *args):
        pass

    def do_POST(self):
        try:
            length = int(self.headers["Content-Length"])
            v.require(self.path == "/v1/run" and 0 < length <= 2048)
            fp = hashlib.sha256(self.connection.getpeercert(True)).hexdigest()
            names = json.loads(self.rfile.read(length))
            with closing(v.connect(self.server.path)) as db:
                result = v.fetch(db, self.server.master, fp, names)
            v.require(result is not None)
        except Exception:
            self.send_error(403)
            return
        body = json.dumps(result).encode()
        self.send_response(200)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Server(http.server.ThreadingHTTPServer):
    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def get_request(self):
        sock, addr = super().get_request()
        sock.settimeout(6)
        return self.ctx.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), addr

    def handle_error(self, request, client_address):
        pass


def server(root, path, db, master, host, port):
    address(host)
    ctx = context(root, True)
    trust = "".join(row[0] for row in db.execute("SELECT pem FROM devices WHERE active=1"))
    v.require(trust)
    ctx.load_verify_locations(cadata=trust)
    srv = Server((host, port), Handler)
    srv.slots = threading.BoundedSemaphore(16)
    srv.ctx, srv.path, srv.master = ctx, path, master
    return srv


def request(root, host, port, names):
    address(host)
    ctx = context(root, False)
    cert, = x509.load_pem_x509_certificates((root / "trusted-server.pem").read_bytes())
    v.require(not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    ctx.load_verify_locations(cadata=cert.public_bytes(ser.Encoding.PEM).decode())
    with closing(http.client.HTTPSConnection(host, port, context=ctx, timeout=10)) as conn:
        conn.connect()
        v.require(conn.sock.getpeercert(True) == cert.public_bytes(ser.Encoding.DER))
        conn.request("POST", "/v1/run", json.dumps(names))
        resp = conn.getresponse()
        v.require(resp.status == 200)
        result = json.loads(resp.read(2**21))
        v.require(set(result) == set(names))
        return result
