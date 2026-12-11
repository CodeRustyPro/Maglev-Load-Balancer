#!/usr/bin/env python3
import argparse
import collections
import contextlib
import json
import os
import socket
import struct
import threading
import time

import bpfmap

BACKENDS = {'b1': (1, '10.77.0.11'), 'b2': (2, '10.77.0.12'), 'b3': (3, '10.77.0.13')}
LOAD = struct.Struct('=QIIII')
ROUTING = struct.Struct('=QII')
POLICIES = {'maglev': 0, 'least': 1, 'two': 2, 'overflow': 3}
STAT_NAMES = ['new', 'b1', 'b2', 'b3', 'override', 'stale', 'unused6', 'unused7']


def u32(n):
    return struct.pack('=I', n)


@contextlib.contextmanager
def netns(name):
    original = os.open('/proc/thread-self/ns/net', os.O_RDONLY)
    target = os.open(f'/var/run/netns/{name}', os.O_RDONLY)
    try:
        os.setns(target, os.CLONE_NEWNET)
        yield
    finally:
        os.setns(original, os.CLONE_NEWNET)
        os.close(original)
        os.close(target)


def udp_socket(ns='lab-lb', timeout=0.02):
    with netns(ns):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    return sock


def open_maps(map_ids):
    return {'loads': bpfmap.Map(map_ids['loads'], 4, LOAD.size),
            'routing': bpfmap.Map(map_ids['routing'], 4, ROUTING.size),
            'stats': bpfmap.Map(map_ids['stats'], 4, 8),
            'connections': bpfmap.Map(map_ids['connections'], 12, 4)}


def read_stats(maps):
    return {name: struct.unpack('=Q', maps['stats'].lookup(u32(i)))[0]
            for i, name in enumerate(STAT_NAMES) if not name.startswith('unused')}


def set_policy(maps, policy, ttl_s, members=('b1', 'b2', 'b3')):
    eligible = sum(1 << BACKENDS[m][0] for m in members)
    maps['routing'].update(u32(0), ROUTING.pack(int(ttl_s * 1e9), POLICIES[policy], eligible))


def reset_kernel_state(maps):
    maps['connections'].clear()
    for i in range(len(STAT_NAMES)):
        maps['stats'].update(u32(i), struct.pack('=Q', 0))
    for _, (bid, _) in BACKENDS.items():
        maps['loads'].update(u32(bid), bytes(LOAD.size))


def command(sock, name, text):
    sock.sendto(text.encode(), (BACKENDS[name][1], 9100))
    deadline = time.monotonic() + 0.5
    while time.monotonic() < deadline:
        try:
            data, _ = sock.recvfrom(4096)
        except socket.timeout:
            continue
        row = json.loads(data)
        if row['backend'] == name:
            return row
    raise TimeoutError(f'{name} telemetry did not answer')


class Collector(threading.Thread):
    def __init__(self, maps, interval_s=0.05, delay_s=0.0, high=8, low=2):
        super().__init__(daemon=True)
        self.maps, self.interval, self.delay = maps, interval_s, delay_s
        self.high, self.low = high, low
        self.paused = False
        self.stopping = threading.Event()
        self.pending = collections.deque()
        self.overloaded = dict.fromkeys(BACKENDS, False)
        self.published = {}
        self.timeline = []
        self.t0 = time.monotonic_ns()
        self.lost = 0

    def sample(self, sock):
        now = time.monotonic_ns()
        for name, (_, ip) in BACKENDS.items():
            sock.sendto(b'STATS', (ip, 9100))
        got = {}
        deadline = time.monotonic() + min(self.interval * 0.8, 0.04)
        while len(got) < len(BACKENDS) and time.monotonic() < deadline:
            try:
                data, _ = sock.recvfrom(4096)
            except socket.timeout:
                continue
            row = json.loads(data)
            got[row['backend']] = row
        self.lost += len(BACKENDS) - len(got)
        return now, got

    def publish(self, measured_ns, name, row):
        waiting = row['waiting']
        if waiting >= self.high:
            self.overloaded[name] = True
        elif waiting <= self.low:
            self.overloaded[name] = False
        value = LOAD.pack(measured_ns, row['work'], waiting, row['workers'], int(self.overloaded[name]))
        self.maps['loads'].update(u32(BACKENDS[name][0]), value)
        self.published[name] = {'measured_ns': measured_ns, 'work': row['work'],
                                'waiting': waiting, 'overloaded': self.overloaded[name]}

    def run(self):
        sock = udp_socket()
        next_tick = time.monotonic()
        while not self.stopping.is_set():
            measured, fresh = self.sample(sock)
            for name, row in fresh.items():
                self.pending.append((measured, name, row))
            now = time.monotonic_ns()
            while self.pending and self.pending[0][0] + self.delay * 1e9 <= now:
                m, name, row = self.pending.popleft()
                if not self.paused:
                    self.publish(m, name, row)
            self.timeline.append({
                't': round((now - self.t0) / 1e9, 3),
                'actual': {n: {'work': r['work'], 'waiting': r['waiting']} for n, r in fresh.items()},
                'seen': {n: {'work': p['work'], 'overloaded': p['overloaded'],
                             'age_ms': round((now - p['measured_ns']) / 1e6, 1)}
                         for n, p in self.published.items()},
                'stats': read_stats(self.maps), 'paused': self.paused})
            next_tick += self.interval
            time.sleep(max(0.0, next_tick - time.monotonic()))
        sock.close()

    def stop(self):
        self.stopping.set()
        self.join(timeout=2)


def main():
    import controller as ctl
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--interval-ms', type=float, default=50)
    parser.add_argument('--delay-ms', type=float, default=0)
    parser.add_argument('--high', type=int, default=8)
    parser.add_argument('--low', type=int, default=2)
    args = parser.parse_args()
    _, ids = ctl.attached()
    collector = Collector(open_maps(ids), args.interval_ms / 1000, args.delay_ms / 1000, args.high, args.low)
    collector.start()
    try:
        while True:
            time.sleep(1)
            row = collector.timeline[-1] if collector.timeline else {}
            print(json.dumps({k: row.get(k) for k in ('t', 'actual', 'seen', 'stats')}), flush=True)
    except KeyboardInterrupt:
        collector.stop()


if __name__ == '__main__':
    main()
