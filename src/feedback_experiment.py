#!/usr/bin/env python3
import argparse
import asyncio
import datetime
import json
import os
import pathlib
import random
import socket
import statistics
import subprocess
import sys
import time

import collector as col
import controller as ctl

ROOT = pathlib.Path(__file__).resolve().parent
VIP = ('10.77.0.200', 8080)
CLIENT_IP = '10.77.0.100'
NORMAL_MS, SLOW_MS = 20.0, 100.0


class Ports:
    def __init__(self):
        self.next = 15000

    def take(self):
        self.next = 15000 if self.next >= 60999 else self.next + 1
        return self.next


async def one_job(loop, i, port, timeout):
    with col.netns('lab-client'):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setblocking(False)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((CLIENT_IP, port))

        async def talk():
            await loop.sock_connect(sock, VIP)
            await loop.sock_sendall(sock, f'JOB {i}\n'.encode())
            data = b''
            while not data.endswith(b'\n'):
                chunk = await loop.sock_recv(sock, 256)
                if not chunk:
                    break
                data += chunk
            return data.decode().split()

        words = await asyncio.wait_for(talk(), timeout)
        if words[:1] == ['DONE']:
            return {'outcome': 'done', 'backend': words[2], 'queue_ms': float(words[3])}
        if words[:1] == ['BUSY']:
            return {'outcome': 'busy', 'backend': words[2]}
        return {'outcome': 'error', 'detail': ' '.join(words)}
    except asyncio.TimeoutError:
        return {'outcome': 'timeout'}
    except OSError as exc:
        return {'outcome': 'error', 'detail': str(exc)}
    finally:
        sock.close()


async def drive(trial, ports, control_sock, collector):
    loop = asyncio.get_running_loop()
    rng = random.Random(trial['seed'])
    arrivals, t = [], 0.0
    while True:
        t += rng.expovariate(trial['rate'])
        if t >= trial['duration']:
            break
        arrivals.append(t)
    events = sorted(trial['events'])
    rows, tasks = [], []
    start = loop.time()

    async def request(i, at):
        result = await one_job(loop, i, ports.take(), trial['timeout'])
        result['t'] = round(at, 4)
        result['latency_ms'] = round((loop.time() - start - at) * 1000, 2)
        rows.append(result)

    for i, at in enumerate(arrivals):
        while events and events[0][0] <= at:
            _, kind, arg = events.pop(0)
            if kind == 'slow':
                col.command(control_sock, arg[0], f'SET {arg[1]}')
            elif kind == 'pause':
                collector.paused = arg
        delay = start + at - loop.time()
        if delay > 0:
            await asyncio.sleep(delay)
        tasks.append(asyncio.create_task(request(i, at)))
    await asyncio.gather(*tasks)
    return sorted(rows, key=lambda r: r['t'])


def pct(values, p):
    if not values:
        return None
    values = sorted(values)
    return round(values[min(len(values) - 1, int(p / 100 * len(values)))], 1)


def summarize(trial, rows, timeline, stats):
    def window(lo, hi):
        part = [r for r in rows if lo <= r['t'] < hi]
        done = [r['latency_ms'] for r in part if r['outcome'] == 'done']
        share = {b: sum(r.get('backend') == b for r in part) for b in col.BACKENDS}
        return {'offered': len(part), 'done': len(done),
                'busy': sum(r['outcome'] == 'busy' for r in part),
                'timeout': sum(r['outcome'] == 'timeout' for r in part),
                'error': sum(r['outcome'] == 'error' for r in part),
                'p50_ms': pct(done, 50), 'p99_ms': pct(done, 99),
                'assigned': share}
    shares = []
    for k in range(int(trial['duration'] / 0.5)):
        part = [r.get('backend') for r in rows if k * 0.5 <= r['t'] < (k + 1) * 0.5 and r.get('backend')]
        if len(part) >= 10:
            shares.append(max(part.count(b) for b in col.BACKENDS) / len(part))
    ages = [s['age_ms'] for row in timeline for s in row['seen'].values()]
    lo, hi = trial.get('slow_window', (0, trial['duration']))
    return {'all': window(0, trial['duration']), 'slow_window': window(lo, hi),
            'concentration_mean': round(statistics.mean(shares), 3) if shares else None,
            'concentration_max': round(max(shares), 3) if shares else None,
            'kernel_stats': stats,
            'override_fraction': round(stats['override'] / stats['new'], 3) if stats['new'] else 0,
            'seen_age_ms_mean': round(statistics.mean(ages), 1) if ages else None,
            'seen_age_ms_max': round(max(ages), 1) if ages else None}


def wait_idle(control_sock, limit=15):
    deadline = time.monotonic() + limit
    while time.monotonic() < deadline:
        if all(col.command(control_sock, n, 'STATS')['work'] == 0 for n in col.BACKENDS):
            return
        time.sleep(0.2)
    raise RuntimeError('Backends did not drain between trials')


def run_trial(trial, maps, ports, control_sock):
    col.reset_kernel_state(maps)
    for name in col.BACKENDS:
        col.command(control_sock, name, f'SET {NORMAL_MS}')
    wait_idle(control_sock)
    col.set_policy(maps, trial['policy'], trial['ttl'])
    collector = col.Collector(maps, trial['interval'], trial['delay'], trial['high'], trial['low'])
    collector.start()
    time.sleep(max(0.3, trial['delay'] + 2 * trial['interval']))
    collector.t0 = time.monotonic_ns()
    rows = asyncio.run(drive(trial, ports, control_sock, collector))
    stats = col.read_stats(maps)
    collector.stop()
    col.set_policy(maps, 'maglev', trial['ttl'])
    for name in col.BACKENDS:
        col.command(control_sock, name, f'SET {NORMAL_MS}')
    return {'trial': trial, 'summary': summarize(trial, rows, collector.timeline, stats),
            'telemetry_lost': collector.lost, 'requests': rows, 'timeline': collector.timeline}


def plan(quick, seed):
    scale = 0.5 if quick else 1.0
    base = {'rate': 120.0, 'timeout': 5.0, 'interval': 0.05, 'delay': 0.0, 'ttl': 0.5,
            'high': 8, 'low': 2, 'seed': seed, 'events': []}
    d = 30 * scale
    slow = {'duration': d, 'slow_window': (5 * scale, 20 * scale),
            'events': [(5 * scale, 'slow', ('b2', SLOW_MS)), (20 * scale, 'slow', ('b2', NORMAL_MS))]}
    trials = []
    for p in ('maglev', 'least', 'two', 'overflow'):
        trials.append({**base, 'scenario': 'equal', 'policy': p, 'duration': 15 * scale})
    for p in ('maglev', 'least', 'two', 'overflow'):
        trials.append({**base, **slow, 'scenario': 'slowdown', 'policy': p})
    for delay in (0.25, 1.0):
        for p in ('least', 'two', 'overflow'):
            trials.append({**base, **slow, 'scenario': f'stale-{int(delay * 1000)}ms', 'policy': p,
                           'delay': delay, 'ttl': delay + 5.0})
    for p in ('least', 'overflow'):
        trials.append({**base, **slow, 'scenario': 'interrupted', 'policy': p,
                       'events': slow['events'] + [(8 * scale, 'pause', True), (14 * scale, 'pause', False)]})
    for t in trials:
        t['name'] = f"{t['scenario']}-{t['policy']}"
    return trials


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--quick', action='store_true', help='half-length trials')
    parser.add_argument('--only', help='comma-separated trial names, e.g. slowdown-least')
    parser.add_argument('--seed', type=int, default=7)
    args = parser.parse_args()
    if os.geteuid():
        parser.error('run with sudo')
    _, ids = ctl.attached()
    for cmd in (['configure', 'b1', 'b2', 'b3'], ['set', 'b1', 'b2', 'b3']):
        subprocess.run([sys.executable, str(ROOT / 'controller.py'), *cmd], check=True, capture_output=True)
    maps = col.open_maps(ids)
    control_sock = col.udp_socket(timeout=0.1)
    for name in col.BACKENDS:
        if 'workers' not in col.command(control_sock, name, 'STATS'):
            raise RuntimeError(f'{name} is not running work_backend.py')
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    out = ROOT.parent / 'run' / 'feedback' / stamp
    out.mkdir(parents=True)
    trials = plan(args.quick, args.seed)
    if args.only:
        wanted = set(args.only.split(','))
        trials = [t for t in trials if t['name'] in wanted]
    ports, summary = Ports(), {}
    for n, trial in enumerate(trials, 1):
        print(f'[{n}/{len(trials)}] {trial["name"]} ({trial["duration"]:.0f}s)', flush=True)
        result = run_trial(trial, maps, ports, control_sock)
        (out / f'{trial["name"]}.json').write_text(json.dumps(result) + '\n')
        summary[trial['name']] = {'trial': trial, **result['summary']}
        s = result['summary']['slow_window']
        print(f'    slow-window p50={s["p50_ms"]} p99={s["p99_ms"]} done={s["done"]}/{s["offered"]} '
              f'busy={s["busy"]} timeout={s["timeout"]} assigned={s["assigned"]} '
              f'overrides={result["summary"]["override_fraction"]} stale={result["summary"]["kernel_stats"]["stale"]}',
              flush=True)
    meta = {'time_utc': stamp, 'kernel': os.uname().release, 'quick': args.quick, 'seed': args.seed}
    (out / 'summary.json').write_text(json.dumps({'meta': meta, 'trials': summary}, indent=2) + '\n')
    latest = ROOT.parent / 'run' / 'feedback' / 'latest'
    if latest.is_symlink() or latest.exists():
        latest.unlink()
    latest.symlink_to(stamp)
    print(f'Results: {out}')


if __name__ == '__main__':
    main()
