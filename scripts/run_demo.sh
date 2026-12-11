#!/bin/bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
if [ "$(id -u)" != 0 ]; then echo 'Run: sudo bash scripts/run_demo.sh' >&2; exit 1; fi
mkdir -p run
exec > >(tee run/session.log) 2>&1
python3 src/lab.py inspect
python3 src/lab.py prepare
python3 src/lab.py stop
sleep 0.5
stamp=$(date -u +%Y%m%dT%H%M%SZ)
mkdir -p "run/history-$stamp"
for file in run/b?.log run/results.json run/*.pcap run/*-packets.txt run/*-capture.log; do
    if [ -f "$file" ]; then mv "$file" "run/history-$stamp/"; fi
done
python3 src/lab.py start
python3 src/lab.py load
python3 src/lab.py exercise
