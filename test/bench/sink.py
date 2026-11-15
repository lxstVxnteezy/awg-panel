#!/usr/bin/env python3
"""HTTP server of the bench: GET serves files, POST reads the body and
throws it away (uploads). Behind Caddy for HTTP/3 and inside the tunnel.

    sink.py ADDR PORT DIR
"""
import http.server
import os
import sys


class Handler(http.server.SimpleHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_POST(self):
        n = 0
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            while True:
                size = int(self.rfile.readline().split(b";")[0], 16)
                if size == 0:
                    self.rfile.readline()
                    break
                n += len(self.rfile.read(size))
                self.rfile.readline()
        else:
            left = int(self.headers.get("Content-Length", 0))
            while left > 0:
                b = self.rfile.read(min(left, 1 << 16))
                if not b:
                    break
                left -= len(b)
                n += len(b)
        body = f"{n}\n".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    addr, port, root = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    os.chdir(root)
    http.server.ThreadingHTTPServer((addr, port), Handler).serve_forever()
