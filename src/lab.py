#!/usr/bin/env python3
import argparse
import json
import os
import pathlib
import signal
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent
REPO = ROOT.parent
RUN = REPO / 'run'
NODES = [('client', 'c0', 'sw-c', '100', '64'), ('lb', 'lb0', 'sw-lb', '1', '01'),
         ('b1', 'b1', 'sw-b1', '11', '11'), ('b2', 'b2', 'sw-b2', '12', '12'),
         ('b3', 'b3', 'sw-b3', '13', '13')]


def run(*args, check=True):
    return subprocess.run(list(map(str, args)), check=check, text=True, capture_output=True)


def ip(*args):
    return run('ip', *args)


def namespaces():
    return {n['name'] for n in json.loads(ip('-j', 'netns', 'list').stdout)}


def create(node):
    name, iface, peer, address, suffix = node
    ns = 'lab-' + name
    ip('netns', 'add', ns)
    ip('link', 'add', iface, 'type', 'veth', 'peer', 'name', peer)
    ip('link', 'set', iface, 'netns', ns)
    ip('link', 'set', peer, 'master', 'br-lab')
    ip('link', 'set', peer, 'up')
    ip('-n', ns, 'link', 'set', iface, 'address', '02:77:00:00:00:' + suffix)
    ip('-n', ns, 'addr', 'add', '10.77.0.' + address + '/24', 'dev', iface)
    ip('-n', ns, 'link', 'set', iface, 'up')
    ip('-n', ns, 'link', 'set', 'lo', 'up')


def configure():
    for name, iface, *_ in NODES:
        ns = 'lab-' + name
        if name == 'lb':
            ip('-n', ns, 'addr', 'replace', '10.77.0.200/32', 'dev', iface)
        elif name.startswith('b'):
            ip('-n', ns, 'addr', 'replace', '10.77.0.200/32', 'dev', 'lo')
            for scope in ('all', 'lo', iface):
                for key, value in (('arp_ignore', 1), ('arp_announce', 2)):
                    ip('netns', 'exec', ns, 'sysctl', '-qw', f'net.ipv4.conf.{scope}.{key}={value}')


def stop_servers():
    for name in ('lab-b1', 'lab-b2', 'lab-b3'):
        if name not in namespaces():
            continue
        for pid in ip('netns', 'pids', name).stdout.split():
            try:
                argv = pathlib.Path('/proc', pid, 'cmdline').read_bytes().split(b'\0')
                if any(str(ROOT / f).encode() in argv for f in ('echo_backend.py', 'work_backend.py')):
                    os.kill(int(pid), signal.SIGTERM)
            except ProcessLookupError:
                pass


def start(kind='echo'):
    RUN.mkdir(exist_ok=True)
    for name in ('b1', 'b2', 'b3'):
        ns = 'lab-' + name
        listeners = ip('netns', 'exec', ns, 'ss', '-H', '-lntp', 'sport = :8080').stdout
        if listeners.strip():
            raise RuntimeError(f'{ns}: port 8080 already occupied: {listeners.strip()}. Inspect and stop that lab process explicitly, or use rebuild.')
    for name in ('b1', 'b2', 'b3'):
        with open(RUN / (name + '.log'), 'a') as log:
            script = 'echo_backend.py' if kind == 'echo' else 'work_backend.py'
            subprocess.Popen(['ip', 'netns', 'exec', 'lab-' + name, sys.executable,
                              str(ROOT / script), name], stdout=log, stderr=log,
                             start_new_session=True)
    time.sleep(0.4)
    for name in ('b1', 'b2', 'b3'):
        if not ip('netns', 'exec', 'lab-' + name, 'ss', '-H', '-lnt', 'sport = :8080').stdout.strip():
            raise RuntimeError(f'{name} failed to listen, see run/{name}.log')


def teardown():
    for name, *_ in NODES:
        ns = 'lab-' + name
        if ns in namespaces():
            for pid in ip('netns', 'pids', ns).stdout.split():
                try:
                    os.kill(int(pid), signal.SIGTERM)
                except ProcessLookupError:
                    pass
            ip('netns', 'del', ns)
    run('ip', 'link', 'del', 'br-lab', check=False)
    for _, _, peer, *_ in NODES:
        run('ip', 'link', 'del', peer, check=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['inspect', 'prepare', 'rebuild', 'teardown', 'start', 'start-work', 'stop', 'load', 'exercise'])
    args = parser.parse_args()
    if os.geteuid():
        parser.error('Run with sudo from your terminal')
    os.chdir(REPO)
    if args.action == 'inspect':
        print(ip('-br', 'link').stdout)
        for ns in sorted(namespaces() & {'lab-' + n[0] for n in NODES}):
            print(ns, ip('-n', ns, '-br', 'address').stdout)
            print(ip('netns', 'exec', ns, 'ss', '-lntp').stdout)
        if 'lab-lb' in namespaces():
            print(ip('-j', '-n', 'lab-lb', '-details', 'link', 'show', 'lb0').stdout)
    elif args.action == 'prepare':
        current = namespaces()
        if not {'lab-client', 'lab-lb', 'lab-b1', 'lab-b2'} <= current:
            raise RuntimeError('Base lab missing: use explicit rebuild')
        if 'lab-b3' not in current:
            create(NODES[-1])
        configure()
    elif args.action == 'rebuild':
        teardown()
        ip('link', 'add', 'br-lab', 'type', 'bridge')
        ip('link', 'set', 'br-lab', 'up')
        for node in NODES:
            create(node)
        configure()
    elif args.action == 'teardown':
        teardown()
    elif args.action == 'start':
        start()
    elif args.action == 'start-work':
        start('work')
    elif args.action == 'stop':
        stop_servers()
    elif args.action == 'load':
        run('make', 'bpf/xdp_lb.o')
        ip('-n', 'lab-lb', 'link', 'set', 'dev', 'lb0', 'xdpgeneric', 'off')
        ip('-n', 'lab-lb', 'link', 'set', 'dev', 'lb0', 'xdpgeneric', 'obj', REPO / 'bpf' / 'xdp_lb.o', 'sec', 'xdp')
    else:
        subprocess.run([sys.executable, str(ROOT / 'experiment.py')], check=True)


if __name__ == '__main__':
    try:
        main()
    except (subprocess.CalledProcessError, RuntimeError) as exc:
        raise SystemExit(str(exc) + '\n' + getattr(exc, 'stderr', ''))
