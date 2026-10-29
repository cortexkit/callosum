#!/usr/bin/env bash
# Run the daemon rigs on Linux; the local machine only submits and streams logs.
set -uo pipefail
[[ $# -eq 0 ]] || { echo "usage: $0" >&2; exit 2; }
root="$(cd "$(dirname "$0")/.." && pwd)" || exit 1
cd "$root" || exit 1

source scripts/lib/motor_submit.sh
motor_submit e2e-remote 16 5400 bash scripts/e2e-gates.sh
