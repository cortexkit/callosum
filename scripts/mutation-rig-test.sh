#!/usr/bin/env bash
# Run one ignored daemon-rig test for a ckdev-mutate command row, then report how
# many tests actually executed. The row's test_count_pattern reads that line.
#
# Usage: scripts/mutation-rig-test.sh <package> <test-target> <exact test path>
#   e.g. scripts/mutation-rig-test.sh fed-module it fed_wire_conformance_dedup::serving_14b_6_fence_dedup
#
# Why a wrapper: the rig tests are #[ignore]d because they build and spawn
# ck-subc from the sibling subconscious checkout. ckdev-mutate 0.8.0 can run
# ignored tests from a cargo row (ignored = "only"), but it passes no test-name
# filter, so such a row runs every ignored test in the `it` target (78 rig
# tests, 6.5 minutes unloaded and 10-25 minutes under load) on the clean tree
# and again on the mutant. Eight of those always fail where their WAN rig or
# sibling repos are missing, and unrelated rig timeouts made rows that also
# forbid extra failures grade WRONG_TEST in 4 of 9 replays. Do not convert
# these rows back to cargo rows: a command row runs exactly the named test
# through this script.
#
# The rig's fixture build (tests/common/binary_cache.rs) captures cargo's
# output, so its progress lines no longer land among libtest's lines here.
#
# Cargo builds the mutant inside this command, so a row's timeout_s must cover
# the build as well as the rig, and on a fresh machine the rig's first ck-subc
# build too. A build failure prints no test summary, so the
# executed count is 0 and ckdev-mutate grades the row ERROR rather than a catch.
set -uo pipefail

if [[ $# -ne 3 ]]; then
    echo "usage: $0 <package> <test-target> <exact test path>" >&2
    exit 2
fi
package=$1
target=$2
test=$3

log=$(mktemp "${TMPDIR:-/tmp}/mutation-rig.XXXXXX")
trap 'rm -f "$log"' EXIT

cargo test --locked -p "$package" --test "$target" -- --ignored --exact "$test" --test-threads=1 2>&1 | tee "$log"
status=${PIPESTATUS[0]}

# Passed plus failed, summed over every libtest summary line. A name that
# matched nothing runs zero tests, which ckdev-mutate refuses as an empty run.
executed=$(awk '/^test result:/ {
    for (i = 1; i < NF; i++) if ($(i + 1) ~ /^(passed|failed);?$/) n += $i
} END { print n + 0 }' "$log")
echo "Executed $executed rig tests"
exit "$status"
