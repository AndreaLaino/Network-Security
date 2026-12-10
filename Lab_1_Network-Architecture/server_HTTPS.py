#!/usr/bin/env python3
"""
HTTPS: TLS, session and mTLS
✕
Build an HTTPS server. The server certificate is self-signed and must contain the name server.netsec.lab among its DNS Subject Alternative Names: the checker connects to your VPN address using that name (SNI). The certificate must be currently valid.

1. TLS server — port 8443
GET / → 200
2. Login with a session cookie — port 8443
POST /login with JSON body {"user": "<name>", "password": "netsec"} → 200 and a session cookie with the Secure and HttpOnly attributes
wrong password → 401, without setting any cookie
GET /me with the cookie → 200 and {"user": "<name>"}; without a valid cookie → 401
3. Client certificate authentication (mTLS) — port 8444
Use the same server certificate.
Accept only clients with a certificate signed by the course CA (ca.crt, in the attachments): a client without a certificate or with a certificate from another CA must be rejected.
GET /whoami → 200 with the Common Name (CN) of the client certificate as a plain text body.
"""

from contextlib import ExitStack
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import ssl
import subprocess
import tempfile
import threading
from urllib.parse import urlsplit


CERT_DIR = Path(__file__).resolve().parent / "certs"
SERVER_CERT = CERT_DIR / "server.crt"
SERVER_KEY = CERT_DIR / "server.key"
COURSE_CA = CERT_DIR / "ca.crt"
SERVER_NAME = "server.netsec.lab"


def ensure_server_certificate():
    """Create or renew the self-signed certificate with the required DNS SAN."""
    CERT_DIR.mkdir(exist_ok=True)
    if SERVER_CERT.exists() and SERVER_KEY.exists():
        result = subprocess.run(
            ["openssl", "verify", "-check_ss_sig", "-CAfile", str(SERVER_CERT),
             "-verify_hostname", SERVER_NAME, str(SERVER_CERT)],
            capture_output=True,
        )
        if result.returncode == 0:
            SERVER_KEY.chmod(0o600)
            return

    with tempfile.TemporaryDirectory(dir=CERT_DIR) as temporary:
        cert = Path(temporary) / "server.crt"
        key = Path(temporary) / "server.key"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-sha256",
             "-nodes", "-days", "365", "-subj", f"/CN={SERVER_NAME}",
             "-addext", f"subjectAltName=DNS:{SERVER_NAME}",
             "-addext", "basicConstraints=critical,CA:FALSE",
             "-addext", "keyUsage=critical,digitalSignature,keyEncipherment",
             "-addext", "extendedKeyUsage=serverAuth",
             "-keyout", str(key), "-out", str(cert)],
            check=True, capture_output=True,
        )
        key.chmod(0o600)
        key.replace(SERVER_KEY)
        cert.replace(SERVER_CERT)


def make_tls_context(ca_file=None):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(SERVER_CERT, SERVER_KEY)
    if ca_file is not None:
        # No system trust store: only the supplied CA may authenticate clients.
        context.load_verify_locations(cafile=ca_file)
        context.verify_mode = ssl.CERT_REQUIRED
    return context


class TLSHTTPServer(ThreadingHTTPServer):
    request_queue_size = 128

    def __init__(self, address, handler, context):
        self.tls_context = context
        self.sessions = {}
        self.sessions_lock = threading.Lock()
        super().__init__(address, handler)

    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(10)
        try:
            connection = self.tls_context.wrap_socket(
                connection, server_side=True, do_handshake_on_connect=False
            )
        except Exception:
            connection.close()
            raise
        return connection, address

    def process_request_thread(self, request, address):
        # Perform handshakes in worker threads so one slow client cannot block others.
        try:
            request.do_handshake()
        except OSError:
            request.close()
            return
        super().process_request_thread(request, address)


class ResponseHandler(BaseHTTPRequestHandler):
    def handle(self):
        try:
            super().handle()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError,
                ssl.SSLEOFError):
            return

    def respond(self, status, data=None, *, text=None, cookie=None, allow=None):
        body = b""
        content_type = None
        if data is not None:
            body = json.dumps(data).encode("utf-8")
            content_type = "application/json"
        elif text is not None:
            body = text.encode("utf-8")
            content_type = "text/plain; charset=utf-8"
        self.send_response(status)
        if content_type is not None:
            self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if cookie is not None:
            self.send_header("Set-Cookie", cookie)
        if allow is not None:
            self.send_header("Allow", allow)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def method_not_allowed(self, allow):
        self.respond(405, {"error": "Method not allowed"}, allow=allow)

    def do_GET(self):
        self.dispatch()

    def do_POST(self):
        self.dispatch()

    def __getattr__(self, name):
        if name.startswith("do_"):
            return self.dispatch
        raise AttributeError(name)


def reject_json_constant(value):
    raise ValueError(f"Invalid JSON constant: {value}")


class SessionHandler(ResponseHandler):
    def dispatch(self):
        path = urlsplit(self.path).path
        if path == "/":
            if self.command == "GET":
                self.respond(200)
            else:
                self.method_not_allowed("GET")
        elif path == "/login":
            if self.command == "POST":
                self.login()
            else:
                self.method_not_allowed("POST")
        elif path == "/me":
            if self.command == "GET":
                self.me()
            else:
                self.method_not_allowed("GET")
        else:
            self.respond(404, {"error": "Not found"})

    def login(self):
        if self.headers.get_content_type() != "application/json":
            self.respond(415, {"error": "Content-Type must be application/json"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length < 0 or self.headers.get("Transfer-Encoding") is not None:
                raise ValueError("Invalid request body framing")
            body = self.rfile.read(length)
            if len(body) != length:
                raise ValueError("Incomplete request body")
            data = json.loads(body.decode("utf-8"), parse_constant=reject_json_constant)
        except (ValueError, RecursionError):
            self.respond(400, {"error": "Malformed JSON body"})
            return
        if not isinstance(data, dict) or not isinstance(data.get("user"), str):
            self.respond(400, {"error": "user must be a string"})
            return
        if data.get("password") != "netsec":
            self.respond(401, {"error": "Invalid credentials"})
            return

        token = secrets.token_urlsafe(32)
        with self.server.sessions_lock:
            self.server.sessions[token] = data["user"]
        cookie = SimpleCookie()
        cookie["session"] = token
        cookie["session"]["path"] = "/"
        cookie["session"]["secure"] = True
        cookie["session"]["httponly"] = True
        cookie["session"]["samesite"] = "Lax"
        self.respond(200, {"user": data["user"]}, cookie=cookie["session"].OutputString())

    def me(self):
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
            token = cookie["session"].value if "session" in cookie else ""
        except CookieError:
            token = ""
        with self.server.sessions_lock:
            user = self.server.sessions.get(token)
        if user is None:
            self.respond(401, {"error": "Invalid session"})
        else:
            self.respond(200, {"user": user})


class MTLSHandler(ResponseHandler):
    def dispatch(self):
        if urlsplit(self.path).path != "/whoami":
            self.respond(404, {"error": "Not found"})
            return
        if self.command != "GET":
            self.method_not_allowed("GET")
            return
        certificate = self.connection.getpeercert()
        common_name = next(
            (value for rdn in certificate.get("subject", ())
             for key, value in rdn if key == "commonName"),
            None,
        )
        if common_name is None:
            self.respond(403, {"error": "Client certificate has no Common Name"})
            return
        self.respond(200, text=common_name)


def main():
    if not COURSE_CA.is_file():
        raise SystemExit(f"Course CA not found: {COURSE_CA}")
    ensure_server_certificate()
    with ExitStack() as stack:
        servers = [
            stack.enter_context(TLSHTTPServer(
                ("0.0.0.0", 8443), SessionHandler, make_tls_context()
            )),
            stack.enter_context(TLSHTTPServer(
                ("0.0.0.0", 8444), MTLSHandler, make_tls_context(COURSE_CA)
            )),
        ]
        threads = [threading.Thread(target=server.serve_forever, daemon=True)
                   for server in servers]
        for thread in threads:
            thread.start()
        print("HTTPS listening on 0.0.0.0:8443; mTLS on 0.0.0.0:8444", flush=True)
        try:
            threading.Event().wait()
        except KeyboardInterrupt:
            pass
        finally:
            for server in servers:
                server.shutdown()
            for thread in threads:
                thread.join()


if __name__ == "__main__":
    main()
