#!/usr/bin/env python3
"""HTTP/3: QUIC

Build an HTTP/3 server on port 4433 UDP, alongside a classic HTTPS server on port 4433 TCP. Remember to open the UDP port in your firewall.

The certificate is self-signed and must contain the name server.netsec.lab among its DNS Subject Alternative Names (the checker sends it as SNI); it must be currently valid.

1. HTTP/3 response
GET / over HTTP/3 (QUIC, ALPN h3) → 200
2. Alt-Svc and negotiated protocol
Over TCP, GET / → 200 with the header Alt-Svc: h3=":4433"
GET /proto → plain text body with the protocol of the request: HTTP/3 over QUIC, HTTP/1.1 or HTTP/2 over TCP
3. Concurrent streams
POST /hash → 200 with the SHA-256 of the received body, in hexadecimal
The checker sends several requests in parallel on the same QUIC connection, with bodies of up to 256 KB.
"""

import asyncio
from dataclasses import dataclass, field
import hashlib
import threading
from urllib.parse import urlsplit

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ConnectionTerminated, ProtocolNegotiated, StreamReset

from server_HTTPS import (
    ResponseHandler,
    SERVER_CERT,
    SERVER_KEY,
    TLSHTTPServer,
    ensure_server_certificate,
    make_tls_context,
)


PORT = 4433
ALT_SVC = f'h3=":{PORT}"'


def response_for(method, path, protocol, digest):
    """Use the same routes for both transports."""
    if path in ("/", "/proto"):
        if method != "GET":
            return 405, b"Method not allowed", "GET"
        return 200, protocol.encode("ascii") if path == "/proto" else b"", None
    if path == "/hash":
        if method != "POST":
            return 405, b"Method not allowed", "POST"
        return 200, digest.hexdigest().encode("ascii"), None
    return 404, b"Not found", None


class HTTPSHandler(ResponseHandler):
    protocol_version = "HTTP/1.1"

    def end_headers(self):
        self.send_header("Alt-Svc", ALT_SVC)
        super().end_headers()

    def dispatch(self):
        try:
            path = urlsplit(self.path).path
            length = int(self.headers.get("Content-Length", "0"))
            if length < 0 or self.headers.get("Transfer-Encoding") is not None:
                raise ValueError("Invalid request body framing")
        except ValueError:
            self.close_connection = True
            self.respond(400, text="Invalid request")
            return

        digest = hashlib.sha256()
        remaining = length
        while remaining:
            chunk = self.rfile.read(min(remaining, 65536))
            if not chunk:
                self.close_connection = True
                self.respond(400, text="Incomplete request body")
                return
            digest.update(chunk)
            remaining -= len(chunk)
        status, body, allow = response_for(
            self.command, path, self.request_version, digest
        )
        self.respond(status, text=body.decode("ascii"), allow=allow)


@dataclass
class RequestState:
    method: str
    path: str
    digest: object = field(default_factory=hashlib.sha256)


class HTTP3Protocol(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = None
        self.requests = {}

    def quic_event_received(self, event):
        if isinstance(event, ProtocolNegotiated) and event.alpn_protocol in H3_ALPN:
            self.http = H3Connection(self._quic)
        elif isinstance(event, StreamReset):
            self.requests.pop(event.stream_id, None)
        elif isinstance(event, ConnectionTerminated):
            self.requests.clear()
            return

        if self.http is None:
            return
        for http_event in self.http.handle_event(event):
            if isinstance(http_event, HeadersReceived):
                if http_event.stream_id not in self.requests:
                    headers = dict(http_event.headers)
                    self.requests[http_event.stream_id] = RequestState(
                        method=headers.get(b":method", b"").decode("ascii", "replace"),
                        path=headers.get(b":path", b"").decode("ascii", "replace")
                        .partition("?")[0],
                    )
            elif isinstance(http_event, DataReceived):
                request = self.requests.get(http_event.stream_id)
                if request is not None:
                    # Each concurrent stream owns an independent incremental hash.
                    request.digest.update(http_event.data)
            else:
                continue

            if http_event.stream_ended and http_event.stream_id in self.requests:
                self.finish_request(http_event.stream_id)

    def finish_request(self, stream_id):
        request = self.requests.pop(stream_id)
        status, body, allow = response_for(
            request.method, request.path, "HTTP/3", request.digest
        )
        headers = [
            (b":status", str(status).encode("ascii")),
            (b"content-type", b"text/plain; charset=utf-8"),
            (b"content-length", str(len(body)).encode("ascii")),
        ]
        if allow is not None:
            headers.append((b"allow", allow.encode("ascii")))
        self.http.send_headers(stream_id, headers, end_stream=not body)
        if body:
            self.http.send_data(stream_id, body, end_stream=True)
        self.transmit()


def make_quic_configuration():
    configuration = QuicConfiguration(
        is_client=False,
        alpn_protocols=H3_ALPN,
        max_data=16 * 1024 * 1024,
        max_stream_data=1024 * 1024,
    )
    configuration.load_cert_chain(SERVER_CERT, SERVER_KEY)
    return configuration


async def run():
    ensure_server_certificate()
    tls_context = make_tls_context()
    tls_context.set_alpn_protocols(["http/1.1"])
    with TLSHTTPServer(("0.0.0.0", PORT), HTTPSHandler, tls_context) as tcp_server:
        quic_server = await serve(
            "0.0.0.0", PORT,
            configuration=make_quic_configuration(),
            create_protocol=HTTP3Protocol,
        )
        tcp_thread = threading.Thread(target=tcp_server.serve_forever, daemon=True)
        tcp_thread.start()
        print(f"HTTP/3 on UDP 0.0.0.0:{PORT}; HTTPS on TCP 0.0.0.0:{PORT}", flush=True)
        try:
            await asyncio.Future()
        finally:
            quic_server.close()
            await asyncio.to_thread(tcp_server.shutdown)
            tcp_thread.join()


if __name__ == "__main__":
    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        pass
