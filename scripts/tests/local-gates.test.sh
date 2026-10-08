#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
mkdir -p "$root/target"
scratch="$(mktemp -d "$root/target/local-gates-test.XXXXXX")"
trap 'rm -rf "$scratch"' EXIT
mkdir "$scratch/bin" "$scratch/logs"
export CHECK_TRACE="$scratch/trace" CHECK_LOGS="$scratch/logs"
: >"$CHECK_TRACE"
for name in cargo python3 mktemp; do
  printf '#!/usr/bin/env bash\necho "%s" >>"$CHECK_TRACE"\n[ "%s" != mktemp ] || echo "$CHECK_LOGS"\n' "$name" "$name" >"$scratch/bin/$name"
  chmod +x "$scratch/bin/$name"
done
printf 'cd() { return 1; }\n' >"$scratch/env"
if BASH_ENV="$scratch/env" PATH="$scratch/bin:$PATH" bash "$root/scripts/local-gates.sh" >"$scratch/output" 2>&1; then
  echo 'FAIL local_gates_failed_cd_runs_no_checks: failed cd returned success' >&2
  exit 1
fi
if [ -s "$CHECK_TRACE" ]; then
  echo 'FAIL local_gates_failed_cd_runs_no_checks: checks ran after failed cd' >&2
  exit 1
fi
echo 'PASS local_gates_failed_cd_runs_no_checks (1 test)'
