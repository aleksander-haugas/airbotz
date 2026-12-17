#!/usr/bin/env python3
"""Local-only HTTPS fixture for AirBotz feed downloader integration tests."""
import http.server
import ssl
import sys
from pathlib import Path


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/ok":
            body = b"192.0.2.10\\n198.51.100.0/24\\n"
            self.send_response(200)
        elif self.path == "/ipsum":
            body = b"192.0.2.10\\t3\\n198.51.100.0\\t2\\n"
            self.send_response(200)
        elif self.path == "/notfound":
            body = b"not found"
            self.send_response(404)
        elif self.path == "/retry":
            body = b"temporarily unavailable"
            self.send_response(503)
        elif self.path == "/rate-limit":
            body = b"rate limited"
            self.send_response(429)
        elif self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/ok")
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()
            return
        elif self.path == "/large":
            body = b"X" * 8192
            self.send_response(200)
        else:
            body = b"bad request"
            self.send_response(400)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass


def main():
    if len(sys.argv) != 4:
        raise SystemExit("usage: server.py READY_FILE CERT KEY")
    ready, cert, key = sys.argv[1:]
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    Path(ready).write_text(str(server.server_address[1]), encoding="ascii")
    try:
        server.serve_forever(poll_interval=0.1)
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
