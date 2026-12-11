#!/usr/bin/env python3
import argparse
import collections
import fcntl
import hashlib
import json
import pathlib
import socket
import struct
import subprocess

SIZE = 251
ROOT = pathlib.Path(__file__).resolve().parent
IDS = {'b1': 1, 'b2': 2, 'b3': 3}
POLICIES = {'maglev': 0, 'least': 1, 'two': 2, 'overflow': 3}


def run(*args):
    return subprocess.check_output(args, text=True)


def u32(n):
    return struct.pack('=I', n)


def raw(value):
    return bytes(int(x, 16) if isinstance(x, str) else x for x in value)


def bp(*args):
    return json.loads(run('bpftool', '-j', *map(str, args)))


def attached():
    link = json.loads(run('ip', '-j', '-n', 'lab-lb', 'link', 'show', 'lb0'))[0]
    xdp = link.get('xdp', {})
    pid = xdp.get('prog', {}).get('id') or xdp.get('prog_id')
    if not pid:
        raise ValueError('No XDP program attached to lab-lb/lb0')
    prog = bp('prog', 'show', 'id', pid)
    if isinstance(prog, list):
        prog = prog[0]
    maps = {}
    for mid in prog.get('map_ids', []):
        m = bp('map', 'show', 'id', mid)
        if isinstance(m, list):
            m = m[0]
        maps[m['name']] = m
    expected = {'connections': ('hash', 12, 4, 4096),
                'maglev': ('array', 4, 4, SIZE), 'backends': ('hash', 4, 12, 16),
                'loads': ('array', 4, 24, 4), 'routing': ('array', 4, 16, 1),
                'stats': ('array', 4, 8, 8)}
    for name, schema in expected.items():
        m = maps.get(name, {})
        actual = (m.get('type'), m.get('bytes_key'), m.get('bytes_value'), m.get('max_entries'))
        if actual != schema:
            raise ValueError(f'Attached program has incompatible {name}: {actual}')
    return int(pid), {name: maps[name]['id'] for name in expected}


def update(mid, key, value):
    run('bpftool', 'map', 'update', 'id', str(mid), 'key', 'hex',
        *[f'{b:02x}' for b in key], 'value', 'hex', *[f'{b:02x}' for b in value])


def dump(mid):
    return bp('map', 'dump', 'id', mid)


def mac(ns, iface):
    link = json.loads(run('ip', '-j', '-n', ns, 'link', 'show', iface))[0]
    address = bytes.fromhex(link['address'].replace(':', ''))
    if len(address) != 6 or address[0] & 1 or address == bytes(6):
        raise ValueError(f'Invalid unicast MAC on {ns}/{iface}')
    return address


def table(names, size=SIZE):
    ids = sorted(IDS[name] for name in names)
    offsets, skips = {}, {}
    for backend in ids:
        digest = hashlib.sha256(f'backend:{backend}'.encode()).digest()
        offsets[backend] = int.from_bytes(digest[:8], 'big') % size
        skips[backend] = int.from_bytes(digest[8:16], 'big') % (size - 1) + 1
    next_index = dict.fromkeys(ids, 0)
    result = [0] * size
    filled = 0
    while filled < size:
        for backend in ids:
            slot = (offsets[backend] + next_index[backend] * skips[backend]) % size
            while result[slot]:
                next_index[backend] += 1
                slot = (offsets[backend] + next_index[backend] * skips[backend]) % size
            result[slot] = backend
            next_index[backend] += 1
            filled += 1
            if filled == size:
                break
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['configure', 'set', 'status', 'flows', 'policy'])
    parser.add_argument('members', nargs='*', choices=None)
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument('--ttl-ms', type=float, default=500,
                        help='policy: ignore load snapshots older than this')
    args = parser.parse_args()
    if args.action == 'policy':
        if len(args.members) != 1 or args.members[0] not in POLICIES:
            parser.error('policy takes one of: ' + ' '.join(POLICIES))
    if args.action in ('set', 'configure'):
        if not args.members or len(set(args.members)) != len(args.members) or any(n not in IDS for n in args.members):
            parser.error('Supply a nonempty unique list from b1 b2 b3')
    elif args.action != 'policy' and (args.members or args.dry_run):
        parser.error('status/flows accept no members or --dry-run')
    with open(__file__, 'rb') as lock:
        fcntl.flock(lock, fcntl.LOCK_SH if args.dry_run else fcntl.LOCK_EX)
        pid, maps = attached()
        if args.action == 'configure':
            src = mac('lab-lb', 'lb0')
            values = {name: mac('lab-' + name, name) + src for name in args.members}
            for name, value in values.items():
                print(name, IDS[name], value.hex(':'))
            if not args.dry_run:
                for name, value in values.items():
                    update(maps['backends'], u32(IDS[name]), value)
        elif args.action == 'set':
            configured = {struct.unpack('=I', raw(e['key']))[0] for e in dump(maps['backends'])}
            if not {IDS[n] for n in args.members} <= configured:
                raise ValueError('Configure every requested backend before updating Maglev')
            new = table(args.members)
            old = [0] * SIZE
            for e in dump(maps['maglev']):
                old[struct.unpack('=I', raw(e['key']))[0]] = struct.unpack('=I', raw(e['value']))[0]
            record = {'program_id': pid, 'members': sorted(args.members), 'table': new,
                      'slots_changed': sum(a != b for a, b in zip(old, new)),
                      'slot_counts': dict(collections.Counter(new))}
            print(json.dumps({k: v for k, v in record.items() if k != 'table'}, indent=2))
            if not args.dry_run:
                current = raw(dump(maps['routing'])[0]['value'])
                ttl, policy, mask = struct.unpack('=QII', current)
                new_mask = sum(1 << IDS[n] for n in args.members)
                update(maps['routing'], u32(0), struct.pack('=QII', ttl, 0, mask & new_mask))
                for slot, backend in enumerate(new):
                    update(maps['maglev'], u32(slot), u32(backend))
                update(maps['routing'], u32(0), struct.pack('=QII', ttl, policy, new_mask))
                if attached()[0] != pid:
                    raise ValueError('XDP attachment changed during update; no success record written')
                (ROOT.parent / 'run').mkdir(exist_ok=True)
                state = ROOT.parent / 'run' / 'last-table.json'
                temporary = state.with_suffix('.tmp')
                temporary.write_text(json.dumps(record, indent=2) + '\n')
                temporary.replace(state)
        elif args.action == 'policy':
            _, _, mask = struct.unpack('=QII', raw(dump(maps['routing'])[0]['value']))
            if not args.dry_run:
                update(maps['routing'], u32(0), struct.pack('=QII', int(args.ttl_ms * 1e6),
                                                             POLICIES[args.members[0]], mask))
            print(json.dumps({'policy': args.members[0], 'ttl_ms': args.ttl_ms,
                              'eligible': [n for n, i in IDS.items() if mask & (1 << i)]}))
        elif args.action == 'flows':
            for e in dump(maps['connections']):
                key = raw(e['key'])
                src, dst = socket.inet_ntoa(key[:4]), socket.inet_ntoa(key[4:8])
                sport, dport = struct.unpack('!HH', key[8:])
                print(f'{src}:{sport} -> {dst}:{dport} b{struct.unpack("=I", raw(e["value"]))[0]}')
        else:
            counts = collections.Counter(struct.unpack('=I', raw(e['value']))[0] for e in dump(maps['maglev']))
            print(json.dumps({'program_id': pid, 'maps': maps, 'slots': dict(counts),
                              'connections': len(dump(maps['connections']))}, indent=2))


if __name__ == '__main__':
    try:
        main()
    except (ValueError, subprocess.CalledProcessError, OSError) as exc:
        raise SystemExit(f'controller: {exc}. A failed set may leave an intermediate table; rerun set.')
