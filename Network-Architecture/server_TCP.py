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
