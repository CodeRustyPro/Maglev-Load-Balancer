#!/bin/bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
if [ "$(id -u)" != 0 ]; then echo 'Run: sudo bash scripts/run_feedback.sh' >&2; exit 1; fi
mkdir -p run/feedback
exec > >(tee run/feedback/session.log) 2>&1
python3 src/lab.py prepare
python3 src/lab.py stop
sleep 0.5
python3 src/lab.py start-work
python3 src/lab.py load
python3 src/feedback_experiment.py "$@"
python3 src/feedback_report.py
chown -R "${SUDO_UID:-0}:${SUDO_GID:-0}" run/feedback
