#!/usr/bin/env python3
"""Onion: hidden service

Publish a v3 onion service with Tor and enter its address below. Start Tor a few minutes before running the test: publishing the service can take 1–2 minutes.

1. Onion site
GET http://<address>.onion/ → 200
2. Proof of ownership
POST http://<address>.onion/claim with a token in the body (plain text) → 200
GET http://<your VPN IP>:8090/claim → the last token received, as plain text
The onion service and port 8090 on your VPN address must therefore share their state.

3. Client authorization
The service must be reachable only by authorized clients: enable v3 client authorization with the course public key (netsec.auth, in the attachments), to be copied into the authorized_clients directory of the service.
A client without the key must be rejected; the checker uses the course key for parts 1 and 2.
"""

import argparse
import base64
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import re
import shutil
import subprocess
import threading
from urllib.parse import urlsplit


PROJECT_DIR = Path(__file__).resolve().parent
AUTH_FILE = PROJECT_DIR / "netsec.auth"
TOR_DIR = PROJECT_DIR / ".tor"
ONION_PORT = 8091
VPN_PORT = 8090


class ClaimStore:
    def __init__(self):
        self.token = b""
        self.lock = threading.Lock()

    def set(self, token):
        with self.lock:
            self.token = token

    def get(self):
        with self.lock:
            return self.token


class ClaimHTTPServer(ThreadingHTTPServer):
    request_queue_size = 128

    def __init__(self, address, handler, store):
        self.store = store
        super().__init__(address, handler)


class ResponseHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def handle(self):
        try:
            super().handle()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            return

    def respond(self, status, body=b"", allow=None):
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if allow:
            self.send_header("Allow", allow)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def dispatch(self):
        # Unsupported requests may have an unread body: close after the response.
        self.close_connection = True
        self.respond(405, b"Method not allowed")

    def __getattr__(self, name):
        if name.startswith("do_"):
            return self.dispatch
        raise AttributeError(name)


class OnionHandler(ResponseHandler):
    def do_GET(self):
        if urlsplit(self.path).path == "/":
            self.respond(200, b"Onion service ready\n")
        else:
            self.respond(404, b"Not found")

    def do_POST(self):
        if urlsplit(self.path).path != "/claim":
            self.close_connection = True
            self.respond(404, b"Not found")
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length < 0 or self.headers.get("Transfer-Encoding") is not None:
                raise ValueError("Invalid request body framing")
        except ValueError:
            self.close_connection = True
            self.respond(400, b"Invalid request body")
            return
        token = self.rfile.read(length)
        if len(token) != length:
            self.close_connection = True
            self.respond(400, b"Incomplete request body")
            return
        self.server.store.set(token)
        self.respond(200, b"OK")


class VPNHandler(ResponseHandler):
    def do_GET(self):
        if urlsplit(self.path).path == "/claim":
            self.respond(200, self.server.store.get())
        else:
            self.respond(404, b"Not found")


def tor_quote(path):
    return '"' + str(path).replace("\\", "\\\\").replace('"', '\\"') + '"'


def prepare_tor_config(state_dir=TOR_DIR, auth_file=AUTH_FILE, onion_port=ONION_PORT):
    """Install the course public key before Tor can publish the service."""
    authorization = auth_file.read_text(encoding="ascii").strip()
    if not re.fullmatch(r"descriptor:x25519:[A-Z2-7]{52}", authorization):
        raise ValueError("netsec.auth must contain one descriptor:x25519 public key")
    public_key = authorization.rsplit(":", 1)[1]
    decoded = base64.b32decode(public_key + "====")
    if len(decoded) != 32 or base64.b32encode(decoded).decode().rstrip("=") != public_key:
        raise ValueError("Invalid x25519 public key in netsec.auth")

    service_dir = state_dir / "service"
    clients_dir = service_dir / "authorized_clients"
    data_dir = state_dir / "data"
    for directory in (state_dir, service_dir, clients_dir, data_dir):
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        directory.chmod(0o700)
    installed_auth = clients_dir / "netsec.auth"
    installed_auth.write_text(authorization + "\n", encoding="ascii")
    installed_auth.chmod(0o600)

    config = state_dir / "torrc"
    config.write_text(
        "SocksPort 0\n"
        "RunAsDaemon 0\n"
        f"DataDirectory {tor_quote(data_dir)}\n"
        "ControlPort auto\n"
        f"ControlPortWriteToFile {tor_quote(state_dir / 'control-port')}\n"
        "CookieAuthentication 1\n"
        f"HiddenServiceDir {tor_quote(service_dir)}\n"
        "HiddenServiceVersion 3\n"
        f"HiddenServicePort 80 127.0.0.1:{onion_port}\n"
        "Log notice stdout\n",
        encoding="utf-8",
    )
    config.chmod(0o600)
    return config


def find_tor():
    binary = shutil.which("tor")
    if binary:
        return binary
    for candidate in ("/opt/homebrew/bin/tor", "/usr/local/bin/tor"):
        if Path(candidate).is_file():
            return candidate
    raise FileNotFoundError("Tor is not installed. On macOS: brew install tor")


def print_onion_address():
    hostname = TOR_DIR / "service" / "hostname"
    try:
        address = hostname.read_text(encoding="ascii").strip()
    except FileNotFoundError:
        return False
    if not re.fullmatch(r"[a-z2-7]{56}\.onion", address):
        return False
    print("\n" + "=" * 64 + "\n"
          "INDIRIZZO .ONION DA INCOLLARE NEL CHECKER:\n\n"
          f"{address}\n\n" + "=" * 64 + "\n", flush=True)
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--http-only", action="store_true",
                        help="Start the HTTP endpoints without starting Tor")
    arguments = parser.parse_args()
    try:
        config = prepare_tor_config()
        tor_binary = None if arguments.http_only else find_tor()
    except (OSError, ValueError) as error:
        raise SystemExit(str(error)) from error

    store = ClaimStore()
    process = None
    with ExitStack() as stack:
        servers = [
            stack.enter_context(ClaimHTTPServer(
                ("127.0.0.1", ONION_PORT), OnionHandler, store
            )),
            stack.enter_context(ClaimHTTPServer(
                ("0.0.0.0", VPN_PORT), VPNHandler, store
            )),
        ]
        threads = [threading.Thread(target=server.serve_forever, daemon=True)
                   for server in servers]
        for thread in threads:
            thread.start()
        print(f"Onion backend: 127.0.0.1:{ONION_PORT}; VPN proof: 0.0.0.0:{VPN_PORT}/claim",
              flush=True)
        try:
            if arguments.http_only:
                threading.Event().wait()
            else:
                process = subprocess.Popen(
                    [tor_binary, "-f", str(config)], stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT, text=True,
                )
                printed_address = print_onion_address()
                for line in process.stdout:
                    print(line, end="", flush=True)
                    if not printed_address:
                        printed_address = print_onion_address()
                    if "Bootstrapped 100%" in line:
                        print_onion_address()
                        print("Tor connesso. Attendi 1–2 minuti per la pubblicazione, "
                              "poi premi Run test.\n", flush=True)
                if process.wait() != 0:
                    raise SystemExit(f"Tor stopped with status {process.returncode}")
        except KeyboardInterrupt:
            pass
        finally:
            if process is not None:
                if process.poll() is None:
                    process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                process.stdout.close()
            for server in servers:
                server.shutdown()
            for thread in threads:
                thread.join()


if __name__ == "__main__":
    main()
