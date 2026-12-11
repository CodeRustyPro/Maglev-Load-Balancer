# XDP + Maglev load balancer

A layer-4 TCP load balancer written as an XDP program, with a small Python
control plane and a self-contained lab built from Linux network namespaces.

* New connections are assigned to a backend through a 251-slot **Maglev**
  consistent-hashing table.
* A **connection table** (BPF hash map) remembers every assignment, so existing
  connections keep their backend when backends are added or drained, with no
  program reload.
* Packets are forwarded by rewriting the Ethernet MAC addresses and returning
  `XDP_TX`. Backends own the VIP on `lo` and reply directly to the client
  (**direct server return**).
* Optional **load-aware policies** for new connections, driven by backend queue
  reports: least reported work, two random choices, and Maglev with overflow.

## Layout

```
bpf/xdp_lb.c            XDP program
src/controller.py       Maglev table builder and BPF map control
src/lab.py              Lab namespaces, backends, program loading
src/echo_backend.py     Echo server used by the demo
src/client.py           Interactive long-lived client
src/experiment.py       Automated add/drain/connection-preservation test
src/work_backend.py     Backend with workers and a bounded queue (load experiment)
src/collector.py        Polls backend load and writes it to a BPF map
src/bpfmap.py           Minimal bpf(2) map access
src/feedback_experiment.py, src/feedback_report.py   Load-policy experiment and charts
scripts/                setup.sh, run_demo.sh, run_feedback.sh
```

## Lab topology

```
client 10.77.0.100 ─┐
LB     10.77.0.1    ├─ br-lab bridge      VIP 10.77.0.200:8080 (on the LB, and on each backend's lo)
b1/b2/b3 10.77.0.11-13 ─┘
```

## Requirements

Linux with root, `clang`, `libbpf-dev`, `bpftool`, `iproute2`, `tcpdump`,
Python 3. Tested on Ubuntu (aarch64), kernel 6.8, generic XDP.

## Usage

```bash
make check                        # build bpf/xdp_lb.o, syntax-check Python
sudo scripts/setup.sh rebuild     # create the lab (namespaces lab-* and bridge br-lab only)
sudo bash scripts/run_demo.sh     # start echo backends, load XDP, run the automated test
```

Manual control:

```bash
sudo python3 src/lab.py load                        # attach a fresh program (clears state)
sudo python3 src/controller.py configure b1 b2 b3   # store backend MACs
sudo python3 src/controller.py set b1 b2            # build the Maglev table
sudo python3 src/controller.py set b1 b2 b3 --dry-run
sudo python3 src/controller.py set b1 b2 b3         # add a backend live
sudo python3 src/controller.py set b1 b3            # drain b2 (existing connections stay)
sudo python3 src/controller.py status
sudo python3 src/controller.py flows
sudo ip netns exec lab-client python3 src/client.py # long-lived test connection
```

Load-aware policies (with `src/work_backend.py` backends and `src/collector.py` running):

```bash
sudo python3 src/controller.py policy overflow --ttl-ms 500   # maglev | least | two | overflow
sudo bash scripts/run_feedback.sh                             # full experiment, about 9 minutes
```

Run output goes to `run/` (ignored by git). `sudo scripts/setup.sh teardown`
removes the lab.

## Results

Adding a third backend changed 91 of 251 Maglev slots (36%, against 67% for
`hash % N`), and a long-lived connection kept working through the add and through
draining its own backend. With one backend slowed to a fifth of its speed, fresh
queue reports cut p99 latency from 3.3 s to about 0.3 s; reports one second old
made least-loaded routing herd and oscillate (p99 2.6 s), as described by
Mitzenmacher, "How Useful Is Old Information?" (IEEE TPDS, 2000). Single runs in
a VM with generic XDP: indicative, not benchmarks.

## Limitations

IPv4 TCP only; backends must share the LB's Ethernet segment; connection entries
never expire (4,096 maximum); fragments are dropped; no health checks.

Most of the code was written with AI coding assistants; design, experiments and
verification by the author.
