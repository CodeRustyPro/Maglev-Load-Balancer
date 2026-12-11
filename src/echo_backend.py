#!/usr/bin/env python3
import json
import socketserver
import sys

NAME = sys.argv[1]


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        print(json.dumps({'backend': NAME, 'client': self.client_address}), flush=True)
        while True:
            data = self.request.recv(65536)
            if not data:
                break
            self.request.sendall(data)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


with Server(('0.0.0.0', 8080), Echo) as server:
    server.serve_forever()
