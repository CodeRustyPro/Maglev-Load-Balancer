#!/usr/bin/env python3
import collections
import contextlib
import datetime
import json
import os
import pathlib
import signal
import socket
import subprocess
import sys
import time

import controller as ctl

ROOT = pathlib.Path(__file__).resolve().parent
RUN = ROOT.parent / 'run'


@contextlib.contextmanager
def client_namespace():
    original = os.open('/proc/self/ns/net', os.O_RDONLY)
    target = os.open('/var/run/netns/lab-client', os.O_RDONLY)
    try:
        os.setns(target, 0)
        yield
    finally:
        os.setns(original, 0)
        os.close(original)
        os.close(target)


def connect():
    with client_namespace():
        return socket.create_connection(('10.77.0.200', 8080), timeout=3)


def echo(sock, payload):
    sock.sendall(payload)
    result = b''
    while len(result) < len(payload):
        chunk = sock.recv(len(payload) - len(result))
        if not chunk:
            raise RuntimeError('Unexpected EOF')
        result += chunk
    if result != payload:
        raise RuntimeError(f'Echo mismatch: {result!r}')


def identity(port):
    for _ in range(50):
        found = []
        for name in ctl.IDS:
            for line in (RUN / (name + '.log')).read_text().splitlines():
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if row.get('client') == ['10.77.0.100', port]:
                    found.append(name)
        if found:
            if len(set(found)) != 1:
                raise RuntimeError(f'Ambiguous reused port {port}: {found}')
            return found[0]
        time.sleep(0.02)
    raise RuntimeError(f'No acceptance log for source port {port}')


def control(*args):
    result = subprocess.run([sys.executable, str(ROOT / 'controller.py'), *args],
                            text=True, capture_output=True, check=True)
    print(result.stdout, end='', flush=True)


def batch(label, expected, count=90):
    counts, failures, ports = collections.Counter(), [], []
    for n in range(count):
        try:
            with connect() as sock:
                port = sock.getsockname()[1]
                echo(sock, f'{label}:{n}:echo verification\n'.encode())
                backend = identity(port)
                counts[backend] += 1
                ports.append({'port': port, 'backend': backend})
        except Exception as exc:
            failures.append(str(exc))
    return {'attempts': count, 'echoes_by_backend': dict(counts), 'failures': failures,
            'accepted_ports': ports, 'passed': not failures and set(counts) == set(expected)}


def main():
    RUN.mkdir(exist_ok=True)
    result = {'time_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
              'stages': {}, 'table_updates': [], 'dsr': 'not independently verified'}
    captures = []
    alice = None
    try:
        program, maps = ctl.attached()
        result['program_ids'] = [program]
        result['macs'] = {n: ctl.mac('lab-' + n, n).hex(':') for n in ctl.IDS}
        result['macs']['lb'] = ctl.mac('lab-lb', 'lb0').hex(':')
        result['macs']['client'] = ctl.mac('lab-client', 'c0').hex(':')
        control('configure', 'b1', 'b2', 'b3')
        control('set', 'b1', 'b2')
        result['table_updates'].append(json.loads((RUN / 'last-table.json').read_text()))
        before_map = ctl.dump(maps['maglev'])
        before_record = (RUN / 'last-table.json').read_bytes()
        control('set', 'b1', 'b2', 'b3', '--dry-run')
        result['dry_run_unchanged'] = before_map == ctl.dump(maps['maglev']) and before_record == (RUN / 'last-table.json').read_bytes()
        for ns, iface, name in [('lab-client', 'c0', 'client'), ('lab-lb', 'lb0', 'lb')]:
            err = open(RUN / (name + '-capture.log'), 'w')
            proc = subprocess.Popen(['ip', 'netns', 'exec', ns, 'tcpdump', '-U', '-n', '-i', iface,
                                     '-w', str(RUN / (name + '.pcap')), 'src host 10.77.0.200 and tcp src port 8080'],
                                    stdout=err, stderr=err)
            captures.append((proc, err, name))
        time.sleep(0.5)
        result['stages']['two_backends'] = batch('two', ['b1', 'b2'])
        alice = connect()
        port = alice.getsockname()[1]
        echo(alice, b'Alice before add\n')
        backend = identity(port)
        result['alice'] = {'port': port, 'backend': backend, 'echo_before': True}
        control('set', 'b1', 'b2', 'b3')
        result['table_updates'].append(json.loads((RUN / 'last-table.json').read_text()))
        result['program_ids'].append(ctl.attached()[0])
        result['stages']['three_backends'] = batch('three', ['b1', 'b2', 'b3'])
        echo(alice, b'Alice after add\n')
        result['alice']['echo_after_add'] = True
        remaining = [n for n in ctl.IDS if n != backend]
        control('set', *remaining)
        result['table_updates'].append(json.loads((RUN / 'last-table.json').read_text()))
        result['program_ids'].append(ctl.attached()[0])
        result['stages']['drain'] = batch('drain', remaining)
        echo(alice, b'Alice after drain\n')
        result['alice']['echo_after_drain'] = True
        key = socket.inet_aton('10.77.0.100') + socket.inet_aton('10.77.0.200') + port.to_bytes(2, 'big') + (8080).to_bytes(2, 'big')
        entry = next(e for e in ctl.dump(maps['connections']) if ctl.raw(e['key']) == key)
        result['alice']['connection_map_backend_id'] = int.from_bytes(ctl.raw(entry['value']), sys.byteorder)
        result['passed'] = (all(s['passed'] for s in result['stages'].values())
                            and len(set(result['program_ids'])) == 1 and result['dry_run_unchanged']
                            and result['alice']['connection_map_backend_id'] == ctl.IDS[backend])
    except Exception as exc:
        result['error'] = str(exc) + '\n' + getattr(exc, 'stderr', '')
        result['passed'] = False
        raise
    finally:
        if alice:
            alice.close()
        time.sleep(0.5)
        for proc, err, name in captures:
            proc.send_signal(signal.SIGINT)
            proc.wait(timeout=5)
            err.close()
            decoded = subprocess.run(['tcpdump', '-nn', '-e', '-r', str(RUN / (name + '.pcap'))],
                                     text=True, capture_output=True)
            (RUN / (name + '-packets.txt')).write_text(decoded.stdout)
        if len(captures) == 2:
            client = (RUN / 'client-packets.txt').read_text()
            lb = (RUN / 'lb-packets.txt').read_text()
            backends_seen = [name for name in ctl.IDS if result['macs'][name] + ' > ' + result['macs']['client'] in client]
            capture_ok = all('0 packets dropped by kernel' in (RUN / (n + '-capture.log')).read_text() for n in ('client', 'lb'))
            result['dsr'] = {'backend_source_macs_seen': backends_seen,
                             'lb_reply_capture_empty': not lb.strip(), 'captures_no_kernel_drops': capture_ok,
                             'verified': bool(backends_seen) and not lb.strip() and capture_ok}
        (RUN / 'results.json').write_text(json.dumps(result, indent=2) + '\n')
        print(json.dumps({k: v for k, v in result.items() if k not in ('stages', 'table_updates')}, indent=2))
    if not result['passed']:
        raise SystemExit('Experiment assertions failed; inspect run/results.json')


if __name__ == '__main__':
    main()
