#!/bin/bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
case "${1:-}" in
  rebuild|prepare|teardown) exec python3 src/lab.py "$1" ;;
  *) echo 'Usage: sudo scripts/setup.sh {rebuild|prepare|teardown}' >&2; exit 2 ;;
esac
