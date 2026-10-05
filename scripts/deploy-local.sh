#!/usr/bin/env bash
# Deploy the landed master build of ck-callosum to this machine's daemon.
#
# The binary is signed with the Apple Development team identity, hardened
# runtime and no entitlements. Hardened runtime is what stops another
# same-user process from attaching a debugger and reading the launch nonce out
# of callosum's memory. The team identity matters because macOS keys a
# privacy grant (Local Network, which callosum needs for router discovery and
# mDNS) on the signing identity: an ad hoc build's grant does not survive the
# next rebuild, so every deploy would ask again. Set
# CK_CALLOSUM_SIGN_IDENTITY to choose the identity; otherwise the keychain's
# Apple Development identity is used, and the script refuses if there is none
# or more than one. The flags are checked
# on the PLACED binary, never on a staged copy, because re-signing at placement
# is the step that would strip them. After the restart, the script checks the
# running process: healthy, the build it reports is HEAD, the image it runs is
# the placed file, and a debugger attach is refused.
#
# Usage: scripts/deploy-local.sh
# Refuses to run unless the tree is clean and HEAD is origin/master, so only
# code that is already on master (and so passed the local gates and CI through
# scripts/train-push.sh) is ever placed.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

bin_dir="${HOME}/.local/share/cortexkit/bin"
placed="${bin_dir}/ck-callosum"
store="${HOME}/.local/share/cortexkit/callosum/store.db"

fail() {
  echo "deploy-local: $*" >&2
  exit 1
}

[ "$(uname -s)" = "Darwin" ] || fail "this script signs with codesign and runs on macOS only"

sign_identity="${CK_CALLOSUM_SIGN_IDENTITY:-}"
if [ -z "$sign_identity" ]; then
  identities="$(security find-identity -v -p codesigning | sed -n 's/.*"\(Apple Development: [^"]*\)".*/\1/p' | sort -u)"
  count="$(printf '%s' "$identities" | grep -c . || true)"
  [ "$count" = "1" ] || fail "expected exactly one Apple Development signing identity in the keychain, found ${count}; set CK_CALLOSUM_SIGN_IDENTITY"
  sign_identity="$identities"
fi
[ -z "$(git status --porcelain)" ] || fail "working tree is not clean"
git fetch -q origin
head="$(git rev-parse HEAD)"
[ "$head" = "$(git rev-parse origin/master)" ] || fail "HEAD ${head:0:7} is not origin/master; deploy only landed code"

echo "deploy-local: building ${head:0:7}"
cargo build --locked --release -p fed-module --bin ck-callosum

# A release build strips debug info, but if the strip step fails (for example
# when a rustc wrapper loses DYLD_* across a SIP-protected exec and
# rust-objcopy cannot load libLLVM), cargo only warns and the build still
# succeeds. The binary then carries debug-map (STABS) entries naming this
# machine's build paths. Refuse it rather than ship it unnoticed.
debug_map="$(nm -a target/release/ck-callosum | awk '$2 == "-"' | wc -l | tr -d ' ')"
[ "$debug_map" = "0" ] || fail "release binary is unstripped (${debug_map} debug-map entries); the debug-info strip failed during the build. Fix the toolchain, or rebuild with CARGO_BUILD_RUSTC_WRAPPER=/opt/homebrew/bin/sccache"

# Sign a copy beside the target, check it, then rename it into place, so the
# daemon never sees a half-written or unsigned file at the placed path.
staged="${bin_dir}/.ck-callosum.deploy.$$"
trap 'rm -f "$staged"' EXIT
cp target/release/ck-callosum "$staged"
# Name the identifier explicitly: codesign otherwise derives it from the file
# name, which is the temp name here, so it would change on every deploy. Under
# a team identity the identifier is part of the designated requirement, and a
# changed one silently voids every keychain item and privacy grant tied to it.
codesign --force --sign "$sign_identity" --options runtime --identifier ck-callosum "$staged"
mv -f "$staged" "$placed"
trap - EXIT

# From here on every check reads the placed binary.
flags="$(codesign -dv "$placed" 2>&1 | sed -n 's/.*flags=\(0x[0-9a-f]*\)(\([^)]*\)).*/\2/p')"
case ",${flags}," in
  *,runtime,*) ;;
  *) fail "placed binary is not hardened (flags: ${flags:-none})" ;;
esac
identifier="$(codesign -dv "$placed" 2>&1 | sed -n 's/^Identifier=//p')"
[ "$identifier" = "ck-callosum" ] || fail "placed binary's signing identifier is '${identifier}', not ck-callosum"
team="$(codesign -dv "$placed" 2>&1 | sed -n 's/^TeamIdentifier=//p')"
case "$team" in
  "" | "not set") fail "placed binary has no team identity; a privacy grant would not survive the next rebuild" ;;
esac
entitlements="$(codesign -d --entitlements - "$placed" 2>/dev/null || true)"
# Match in the shell, not with `printf | grep -q`: under pipefail, grep -q
# exiting on the first match can kill printf with SIGPIPE, and the failed
# pipeline would then read as "no match" and let the binary through.
if [[ "$entitlements" == *get-task-allow* ]]; then
  fail "placed binary carries get-task-allow, which reopens debugger attach"
fi
echo "deploy-local: placed binary is hardened (flags: ${flags}), team ${team}"

ck module restart callosum

# Wait for the new process to register and report its build.
deadline=$((SECONDS + 90))
provenance=""
while [ $SECONDS -lt $deadline ]; do
  sleep 3
  provenance="$(ck --json provenance callosum 2>/dev/null | python3 -c '
import json, sys
m = json.load(sys.stdin)["modules"][0]
b = m["module_declared"]["build"]
print(b["build_git_sha"], b["store_schema_version"], m["daemon_observed"]["running_image"]["status"])
' 2>/dev/null || true)"
  case "$provenance" in
    "${head} "*" match") break ;;
  esac
done
case "$provenance" in
  "${head} "*" match") ;;
  *) fail "running callosum did not report build ${head:0:7} on the placed image (got: ${provenance:-nothing})" ;;
esac
# Health reads "unknown" until the supervisor's first probe after the
# restart, so wait for a verdict; a degraded or failing one ends the deploy.
health=""
while [ $SECONDS -lt $deadline ]; do
  health="$(ck module status callosum | sed -n '1s/.* — //p')"
  case "$health" in
    "running, healthy") break ;;
    *degraded*|*failing*) fail "callosum reports '${health}' after the restart" ;;
  esac
  sleep 3
done
[ "$health" = "running, healthy" ] || fail "callosum did not report healthy in time (last: ${health:-nothing})"
echo "deploy-local: running build ${head:0:7}, schema $(echo "$provenance" | cut -d' ' -f2), image matches"

# The JSON status carries no pid; the human status line does ("pid N · started").
pid="$(ck module status callosum | sed -n 's/^ *pid \([0-9][0-9]*\) .*/\1/p' | head -1)"
[ -n "$pid" ] || fail "could not read callosum's pid"

# The check that hardening works on the running process, not only on the file:
# a debugger attach from this shell must be refused. On a binary without
# hardened runtime it succeeds silently under Developer Mode.
if lldb --batch -p "$pid" -o "process detach" >/tmp/deploy-local-lldb.$$ 2>&1 \
  && grep -q "Process ${pid} stopped" /tmp/deploy-local-lldb.$$; then
  rm -f /tmp/deploy-local-lldb.$$
  fail "a debugger attached to callosum (pid ${pid}); hardened runtime is not in effect"
fi
rm -f /tmp/deploy-local-lldb.$$
echo "deploy-local: debugger attach to pid ${pid} refused"

counts="$(sqlite3 "$store" "SELECT (SELECT COUNT(*) FROM roster), (SELECT COUNT(*) FROM dedup_ledger WHERE state = 'admitted')")"
echo "deploy-local: roster rows and admitted ledger rows: ${counts}"
echo "deploy-local: done"
