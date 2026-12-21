#!/usr/bin/env python3
"""Tiny demo backend: answers HTTP (TCP) and UDP with its own name.

usage: backend_server.py NAME [--http-port 80] [--udp-port 5353]

  GET /        -> "NAME\n"
  GET /big     -> 512 KiB payload (used to prove responses bypass the LB)
  UDP datagram -> "NAME"
"""
import argparse
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BIG = b"x" * (512 * 1024)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("name")
    ap.add_argument("--http-port", type=int, default=80)
    ap.add_argument("--udp-port", type=int, default=5353)
    args = ap.parse_args()
    name = args.name.encode()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"  # keep-alive: several requests per connection

        def do_GET(self):
            body = BIG if self.path == "/big" else name + b"\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Backend", args.name)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    def udp_loop():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("0.0.0.0", args.udp_port))
        while True:
            _, peer = s.recvfrom(2048)
            s.sendto(name, peer)

    threading.Thread(target=udp_loop, daemon=True).start()
    ThreadingHTTPServer.allow_reuse_address = True
    ThreadingHTTPServer(("0.0.0.0", args.http_port), Handler).serve_forever()


if __name__ == "__main__":
    main()
