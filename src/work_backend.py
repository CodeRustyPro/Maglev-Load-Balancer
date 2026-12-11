#!/usr/bin/env python3
import argparse
import json
import queue
import socket
import socketserver
import threading
import time

parser = argparse.ArgumentParser()
parser.add_argument('name')
parser.add_argument('--workers', type=int, default=2)
parser.add_argument('--queue', type=int, default=64, help='max waiting jobs')
parser.add_argument('--service-ms', type=float, default=20.0)
args = parser.parse_args()

jobs = queue.Queue(maxsize=args.queue)
lock = threading.Lock()
state = {'executing': 0, 'service_ms': args.service_ms, 'done': 0, 'rejected': 0}


class Job:
    def __init__(self, job_id):
        self.id, self.enqueued, self.done = job_id, time.monotonic(), threading.Event()
        self.queue_ms = self.service_ms = 0.0


def worker():
    while True:
        job = jobs.get()
        with lock:
            state['executing'] += 1
            service = state['service_ms']
        start = time.monotonic()
        job.queue_ms = (start - job.enqueued) * 1000
        time.sleep(service / 1000)
        job.service_ms = (time.monotonic() - start) * 1000
        with lock:
            state['executing'] -= 1
            state['done'] += 1
        job.done.set()


class Handler(socketserver.StreamRequestHandler):
    timeout = 5

    def handle(self):
        line = self.rfile.readline(256).decode(errors='replace').split()
        if len(line) != 2 or line[0] != 'JOB':
            return
        job = Job(line[1])
        try:
            jobs.put_nowait(job)
        except queue.Full:
            with lock:
                state['rejected'] += 1
            self.wfile.write(f'BUSY {job.id} {args.name}\n'.encode())
            return
        job.done.wait()
        self.wfile.write(f'DONE {job.id} {args.name} {job.queue_ms:.1f} {job.service_ms:.1f}\n'.encode())


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 1024


def telemetry():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(('0.0.0.0', 9100))
    while True:
        data, peer = sock.recvfrom(256)
        words = data.decode(errors='replace').split()
        if words[:1] == ['SET'] and len(words) == 2:
            with lock:
                state['service_ms'] = float(words[1])
        with lock:
            waiting, executing = jobs.qsize(), state['executing']
            reply = {'backend': args.name, 'waiting': waiting, 'executing': executing,
                     'work': waiting + executing, 'workers': args.workers,
                     'service_ms': state['service_ms'], 'done': state['done'],
                     'rejected': state['rejected'], 'mono_ns': time.monotonic_ns()}
        sock.sendto(json.dumps(reply).encode(), peer)


for _ in range(args.workers):
    threading.Thread(target=worker, daemon=True).start()
threading.Thread(target=telemetry, daemon=True).start()
print(json.dumps({'backend': args.name, 'workers': args.workers, 'queue': args.queue,
                  'service_ms': args.service_ms}), flush=True)
with Server(('0.0.0.0', 8080), Handler) as server:
    server.serve_forever()
