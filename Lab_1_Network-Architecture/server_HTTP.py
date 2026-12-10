#!/usr/bin/env python3
"""
HTTP: mini API

Build an HTTP server listening on port 8080.

1. Routing
GET / → 200
any other path → 404
2. JSON echo
GET /echo?msg=<text> → 200 with Content-Type: application/json and body {"msg": "<text>"}, where <text> is the decoded value of the parameter.
3. REST resource /notes
POST /notes with JSON body {"text": "..."} and Content-Type: application/json → 201 with {"id": <integer>}
GET /notes/<id> → 200 with {"id": <id>, "text": "..."}
DELETE /notes/<id> → 204; from then on the note no longer exists
missing note or non-numeric id → 404
unsupported method on /notes (e.g. PUT) → 405
malformed JSON, missing or non-string text → 400
Content-Type other than application/json → 415
JSON responses must have Content-Type: application/json.
"""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


def reject_json_constant(value):
    raise ValueError(f"Invalid JSON constant: {value}")


class APIHandler(BaseHTTPRequestHandler):
    def respond(self, status, data=None, allow=None):
        body = b"" if data is None else json.dumps(data).encode("utf-8")
        self.send_response(status)
        if data is not None:
            self.send_header("Content-Type", "application/json")
        if allow is not None:
            self.send_header("Allow", allow)
        if status != 204:
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def method_not_allowed(self, allow):
        self.respond(405, {"error": "Method not allowed"}, allow=allow)

    #Routing
    def dispatch(self):
        try:
            url = urlsplit(self.path)
        except ValueError:
            self.respond(400, {"error": "Invalid URL"})
            return

        if url.path == "/":
            if self.command == "GET":
                self.respond(200)
            else:
                self.method_not_allowed("GET")
            return

        # JSON echo
        if url.path == "/echo":
            if self.command != "GET":
                self.method_not_allowed("GET")
                return
            query = parse_qs(url.query, keep_blank_values=True)
            self.respond(200, {"msg": query.get("msg", [""])[0]})
            return

        # Notes resource
        if url.path == "/notes":
            if self.command == "POST":
                self.create_note()
            else:
                self.method_not_allowed("POST")
            return

        if url.path.startswith("/notes/"):
            identifier = url.path[len("/notes/"):]
            if not identifier or not identifier.isascii() or not identifier.isdigit():
                self.respond(404, {"error": "Note not found"})
                return
            try:
                note_id = int(identifier)
            except ValueError:
                self.respond(404, {"error": "Note not found"})
                return
            self.access_note(note_id)
            return

        self.respond(404, {"error": "Not found"})

    def create_note(self):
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
            data = json.loads(
                body.decode("utf-8"), parse_constant=reject_json_constant
            )
        except (ValueError, RecursionError):
            self.respond(400, {"error": "Malformed JSON body"})
            return

        if not isinstance(data, dict) or not isinstance(data.get("text"), str):
            self.respond(400, {"error": "text must be a string"})
            return

        with self.server.notes_lock:
            note_id = self.server.next_id
            self.server.next_id += 1
            self.server.notes[note_id] = data["text"]
        self.respond(201, {"id": note_id})

    def access_note(self, note_id):
        if self.command not in ("GET", "DELETE"):
            self.method_not_allowed("GET, DELETE")
            return

        with self.server.notes_lock:
            if note_id not in self.server.notes:
                status, data = 404, {"error": "Note not found"}
            elif self.command == "DELETE":
                del self.server.notes[note_id]
                status, data = 204, None
            else:
                status, data = 200, {
                    "id": note_id, "text": self.server.notes[note_id]
                }
        self.respond(status, data)

    do_GET = dispatch
    do_POST = dispatch
    do_DELETE = dispatch

    def __getattr__(self, name):
        if name.startswith("do_"):
            return self.dispatch
        raise AttributeError(name)


class APIServer(ThreadingHTTPServer):
    request_queue_size = 128

    def __init__(self, address=("0.0.0.0", 8080)):
        self.notes = {}
        self.next_id = 1
        self.notes_lock = threading.Lock()
        super().__init__(address, APIHandler)


def main():
    with APIServer() as server:
        print("HTTP server listening on http://0.0.0.0:8080", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
