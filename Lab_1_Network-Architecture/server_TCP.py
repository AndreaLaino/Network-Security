"""
TCP: line-based server

Build a TCP server listening on port 9001 that implements a small text protocol.

Protocol rules

Every command and every response is a line terminated by \n. Commands are uppercase.
Each command gets exactly one response, in the same order.
A connection can carry many commands: the server keeps listening until the client closes it.
Text, keys and values are printable ASCII.
1. Basic commands

PING → PONG
ECHO <text> → <text> (everything after the first space, spaces included)
unknown command → ERR
2. Key-value store

SET <key> <value> → OK (the key has no spaces, the value is the rest of the line; a new SET overwrites)
GET <key> → the value, or NOT_FOUND
SET without a value or GET without a key → ERR
Stored values must be visible from every connection.

3. Framing and concurrency

Several commands may arrive in a single TCP segment, and a command may arrive split across several segments.
The server must handle several clients at the same time.
"""

import socketserver
import threading            #The server must handle several clients at the same time.


class CommandHandler(socketserver.StreamRequestHandler):
    #A connection can carry many commands: the server keeps listening until the client closes it.
    def handle(self):
        try:
            for line in self.rfile:
                if not line.endswith(b"\n"):    #Every command and every response is a line terminated by \n.
                    return  
                response = self.server.execute(line[:-1])
                self.wfile.write(response + b"\n")
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            return


class CommandServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

    def __init__(self, address=("0.0.0.0", 9001)):
        self.values = {}
        self.values_lock = threading.Lock()
        super().__init__(address, CommandHandler)

    #Commands are uppercase.
    #Each command gets exactly one response, in the same order.
    def execute(self, line: bytes) -> bytes:
        if any(character < 32 or character > 126 for character in line):
            return b"ERR"

        command, separator, arguments = line.partition(b" ")
        if command == b"PING" and not separator:
            return b"PONG"

        if command == b"ECHO" and separator:
            return arguments

        if command == b"SET" and separator:
            key, value_separator, value = arguments.partition(b" ")
            if key and value_separator and value:
                with self.values_lock:
                    self.values[key] = value
                return b"OK"

        if command == b"GET" and arguments and b" " not in arguments:
            with self.values_lock:
                return self.values.get(arguments, b"NOT_FOUND")

        return b"ERR"


def main():
    with CommandServer() as server:
        print("TCP server listening on 0.0.0.0:9001", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
