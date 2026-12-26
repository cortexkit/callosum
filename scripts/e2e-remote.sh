#!/usr/bin/env bash
# Run the daemon rigs on Linux; the local machine only submits and streams logs.
# With names of suites it runs only those, which is no gate: use it to look again at
# a suite that was red.
set -uo pipefail
for suite in "$@"; do
    [[ "$suite" =~ ^[a-z][a-z0-9_-]*$ ]] || { echo "usage: $0 [suite...]" >&2; exit 2; }
done
root="$(cd "$(dirname "$0")/.." && pwd)" || exit 1
cd "$root" || exit 1

source scripts/lib/motor_submit.sh
source scripts/lib/previous_public.sh
previous=$(previous_public_checkout HEAD) || { echo "couldn't check out the last public version" >&2; exit 1; }
CALLOSUM_SECOND_SIBLING="$previous" motor_submit e2e-remote 16 5400 \
    env CALLOSUM_E2E_ONLY="$*" CALLOSUM_PREVIOUS_ROOT="$previous" bash scripts/e2e-gates.sh
