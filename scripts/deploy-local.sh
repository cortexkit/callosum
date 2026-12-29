#!/usr/bin/env bash
# Deploy ck-callosum to this machine's daemon, from a release package or from
# local master.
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
# running process: healthy, the build it reports is the expected commit, the
# image it runs is the placed file, and a debugger attach is refused.
#
# Usage: scripts/deploy-local.sh --package <ck-callosum-darwin-{arm64,x64}.zip>
#        scripts/deploy-local.sh
#
# With --package, nothing is compiled here: the program comes from a package,
# with its .sha256 beside it, and is only signed again with the local identity.
# From a package that holds an app, the program is taken out of the app and
# installed as a plain one; only `ck upgrade` installs apps. Prefer a package,
# because a release build takes several minutes on all cores. The checkout may be in any state; the program names its
# own commit, which must be on origin.
#
# Without it, the script builds HEAD and requires a clean tree on local master,
# so provenance names a committed build. Unpushed commits are allowed: observe
# the deployed change before full gates.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

bin_dir="${HOME}/.local/share/cortexkit/bin"
placed="${bin_dir}/ck-callosum"
data_dir="${XDG_DATA_HOME:-${HOME}/.local/share}/cortexkit/callosum"
store="${data_dir}/store.db"
backup_root="${data_dir}/deploy-backup"
# The daemon marks a module first-party only when a development placement
# record names the program it spawns and a commit on origin. Subconscious owns
# the record format and its writer; use that writer from the sibling checkout.
dev_origin_lib="${repo_root}/../subconscious/scripts/fleet/lib/dev_origin_record.py"
candidate=""
staged=""
debug_output=""
unpacked=""
changed=false
# Set only on the last line. macOS's /bin/bash 3.2 exits with status 0, even
# inside the EXIT trap, when `set -u` trips on an unbound name, so cleanup
# treats a 0 without this flag as a failure and rolls back.
finished=false

verified_binary() {
  codesign --verify --strict "$1" >/dev/null 2>&1 || return 1
  local info entitlements
  info="$(codesign -dv "$1" 2>&1)" || return 1
  info=$'\n'"$info"$'\n'
  [[ "$info" == *$'\nIdentifier=ck-callosum\n'* && "$info" == *'(runtime)'* ]] || return 1
  [[ "$info" == *'TeamIdentifier='* && "$info" != *'TeamIdentifier=not set'* ]] || return 1
  entitlements="$(codesign -d --entitlements - "$1" 2>/dev/null)" || return 1
  [[ "$entitlements" != *get-task-allow* ]]
}

rollback() {
  local backup="$candidate" supported actual restore
  [ -n "$backup" ] || backup="${backup_root}/previous"
  if [ ! -f "$backup/binary" ] || [ ! -f "$backup/schema" ]; then
    echo 'deploy-local: rollback refused: no verified backup with schema metadata' >&2
  elif ! verified_binary "$backup/binary"; then
    echo 'deploy-local: rollback refused: backup signature or hardening is invalid' >&2
  elif ! ck --json module stop callosum | python3 -c '
import json, sys
ack = json.load(sys.stdin)
module = ack["module"]
# The daemon answers only after the process has exited, and lists the module as
# disabled only then. applied is false when it was already stopped, which is fine.
sys.exit(not (ack["module_id"] == "callosum"
              and module["enabled"] is False and module["state"] == "disabled"))
'; then
    echo 'deploy-local: rollback refused: could not confirm callosum is stopped and disabled' >&2
  else
    supported="$(<"$backup/schema")"
    # The supervisor keeps the candidate disabled through the schema read and
    # swap. A failed read is unknown, never evidence that downgrade is safe.
    actual="$(python3 - "$store" <<'PY'
import pathlib, sqlite3, sys
db = sqlite3.connect(pathlib.Path(sys.argv[1]).resolve().as_uri() + '?mode=ro', uri=True)
try:
    # The store says which step a program has to know. A store that is silent needs its last.
    # No apostrophe in here: the bash of macOS counts it as a quote inside $(...).
    marked = db.execute("SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'cortexkit_schema_needed'").fetchone()
    needed = marked and db.execute("SELECT version FROM cortexkit_schema_needed WHERE namespace = 'fed'").fetchone()
    print((needed or db.execute("SELECT COALESCE(MAX(version), 0) FROM cortexkit_schema_version WHERE namespace = 'fed'").fetchone())[0])
finally:
    db.close()
PY
    )" || actual=""
    if [[ ! "$supported" =~ ^[0-9]+$ || ! "$actual" =~ ^[0-9]+$ ]]; then
      echo 'deploy-local: rollback refused: store or backup schema is unknown' >&2
    elif [ "$actual" -gt "$supported" ]; then
      echo "deploy-local: rollback refused: the store needs schema ${actual}, and the backup supports ${supported}" >&2
    else
      restore="$(mktemp "${bin_dir}/.ck-callosum.rollback.XXXXXX")" || return
      # The record names the candidate's program, so it must not outlive it.
      dev_origin_record "" "" || echo 'deploy-local: could not remove the development placement record' >&2
      if cp "$backup/binary" "$restore" && chmod 755 "$restore" && mv -f "$restore" "$placed"; then
        if ck module start callosum; then
          echo 'deploy-local: restored and started previous binary; store untouched' >&2
          [ -z "$candidate" ] || rm -rf "$candidate"
          candidate=""
          return
        fi
        echo 'deploy-local: rollback binary restored but start failed' >&2
      fi
      rm -f "$restore"
    fi
  fi
  printf 'deploy-local: manual recovery (only after confirming callosum is stopped and checking schema compatibility): cp %q %q && chmod 755 %q && ck module start callosum\n' "$backup/binary" "$placed" "$placed" >&2
}

cleanup() {
  local status=$?
  trap - EXIT
  if [ "$status" = 0 ] && ! "$finished"; then
    echo 'deploy-local: stopped before finishing; treating it as a failure' >&2
    status=1
  fi
  if [ "$status" != 0 ] && "$changed"; then
    rollback || echo 'deploy-local: rollback could not complete; store untouched' >&2
  elif [ "$status" != 0 ] && [ -n "$candidate" ]; then
    rm -rf "$candidate"
  fi
  [ -z "$staged" ] || rm -f "$staged"
  [ -z "$debug_output" ] || rm -f "$debug_output"
  [ -z "$unpacked" ] || rm -rf "$unpacked"
  exit "$status"
}
trap cleanup EXIT

fail() {
  echo "deploy-local: $*" >&2
  exit 1
}

# dev_origin_record COMMIT DIGEST writes the record; an empty COMMIT removes it.
# The daemon reads the record only when it spawns the module, so this runs
# before each restart or start.
dev_origin_record() {
  if [ ! -f "$dev_origin_lib" ]; then
    echo "deploy-local: no development placement record: ${dev_origin_lib} is missing" >&2
    return 0
  fi
  python3 -B "$dev_origin_lib" callosum "$1" "$2"
}

package=""
case "$#:${1:-}" in
  0:) ;;
  2:--package) package="$2" ;;
  *) fail "usage: deploy-local.sh [--package <ck-callosum-darwin-{arm64,x64}.zip>]" ;;
esac
[ "$(uname -s)" = "Darwin" ] || fail "this script signs with codesign and runs on macOS only"

sign_identity="${CK_CALLOSUM_SIGN_IDENTITY:-}"
if [ -z "$sign_identity" ]; then
  identities="$(security find-identity -v -p codesigning | sed -n 's/.*"\(Apple Development: [^"]*\)".*/\1/p' | sort -u)"
  count="$(printf '%s' "$identities" | grep -c . || true)"
  [ "$count" = "1" ] || fail "expected exactly one Apple Development signing identity in the keychain, found ${count}; set CK_CALLOSUM_SIGN_IDENTITY"
  sign_identity="$identities"
fi
if [ -n "$package" ]; then
  (cd "$(dirname "$package")" && shasum -a 256 -c "$(basename "$package").sha256" >/dev/null) \
    || fail "the package doesn't match its .sha256 file, or that file is missing"
  unpacked="$(mktemp -d "${TMPDIR:-/tmp}/deploy-local-package.XXXXXX")"
  unzip -q "$package" -d "$unpacked" || fail "could not unpack the package"
  app="${unpacked}/Connected Devices.app"
  if [ -d "$app" ]; then
    # The signature of an app's program names files around it, so macOS kills a
    # plain copy. The new signature below doesn't name them.
    codesign --verify --strict --deep "$app" || fail "the packaged app's signature isn't valid"
    release_bin="${app}/Contents/MacOS/ck-callosum"
  else
    release_bin="${unpacked}/ck-callosum"
    codesign --verify --strict "$release_bin" || fail "the packaged program's signature isn't valid"
  fi
  [ -f "$release_bin" ] || fail "the package has no ck-callosum"
  head="$("$release_bin" --manifest | python3 -c '
import json, re, sys
commit = json.load(sys.stdin)["provenance"]["build_git_sha"]
assert re.fullmatch("[0-9a-f]{40}", commit)
print(commit)
')" || fail "the packaged program doesn't name its commit"
  git fetch -q origin
  [ -n "$(git for-each-ref --contains "$head" refs/remotes/origin/)" ] \
    || fail "the package's commit ${head:0:7} is on no origin branch"
  echo "deploy-local: taking ${head:0:7} from the package"
else
  [ -z "$(git status --porcelain)" ] || fail "working tree is not clean"
  [ "$(git symbolic-ref --quiet --short HEAD)" = master ] || fail "deploy only from local master (not a task branch or detached HEAD)"
  git fetch -q origin
  head="$(git rev-parse HEAD)"
  ahead="$(git rev-list --count origin/master..HEAD)"
  if [ "$ahead" -gt 0 ]; then
    echo "deploy-local: WARNING: deployed commit ${head:0:7} isn't pushed yet (ahead of origin/master)" >&2
  fi

  echo "deploy-local: building ${head:0:7}"
  # Shares release-build.sh so local deploys remap build-machine paths out of the
  # binary and pass the same binary checks as the release.
  bash scripts/release-build.sh
  # cargo honours CARGO_TARGET_DIR, so read the binary from the same place.
  release_bin="${CARGO_TARGET_DIR:-target}/release/ck-callosum"
fi

# The existing executable has no manifest CLI. Bind its supported schema to a
# private snapshot only when provenance says the running image matches it.
if [ -f "$placed" ] && verified_binary "$placed"; then
  backup_schema="$(ck --json provenance callosum 2>/dev/null | python3 -c '
import json, sys
m = json.load(sys.stdin)["modules"][0]
assert m["daemon_observed"]["running_image"]["status"] == "match"
s = str(m["module_declared"]["build"]["store_schema_version"])
assert s.isdecimal()
print(s)
' 2>/dev/null)" || backup_schema=""
  if [ -n "$backup_schema" ]; then
    (umask 077; mkdir -p "$backup_root")
    chmod 700 "$backup_root"
    candidate="$(mktemp -d "${backup_root}/.candidate.XXXXXX")"
    cp "$placed" "$candidate/binary"
    chmod 600 "$candidate/binary"
    printf '%s\n' "$backup_schema" >"$candidate/schema"
    chmod 600 "$candidate/schema"
  fi
fi

# A release build strips debug info, but if the strip step fails (for example
# when a rustc wrapper loses DYLD_* across a SIP-protected exec and
# rust-objcopy cannot load libLLVM), cargo only warns and the build still
# succeeds. The binary then carries debug-map (STABS) entries naming this
# machine's build paths. Refuse it rather than ship it unnoticed.
debug_map="$(nm -a "$release_bin" | awk '$2 == "-"' | wc -l | tr -d ' ')"
[ "$debug_map" = "0" ] || fail "release binary is unstripped (${debug_map} debug-map entries); the debug-info strip failed during the build. Fix the toolchain, or rebuild with CARGO_BUILD_RUSTC_WRAPPER=/opt/homebrew/bin/sccache"

# Sign a copy beside the target, check it, then rename it into place, so the
# daemon never sees a half-written or unsigned file at the placed path.
staged="$(mktemp "${bin_dir}/.ck-callosum.deploy.XXXXXX")"
cp "$release_bin" "$staged"
chmod 755 "$staged"
# Name the identifier explicitly: codesign otherwise derives it from the file
# name, which is the temp name here, so it would change on every deploy. Under
# a team identity the identifier is part of the designated requirement, and a
# changed one silently voids every keychain item and privacy grant tied to it.
codesign --force --sign "$sign_identity" --options runtime --identifier ck-callosum "$staged"
mv -f "$staged" "$placed"
changed=true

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

# Only a commit on an origin branch counts as published; a check branch pushed
# for CI is enough. Without one, remove any older record so it can't describe
# this program.
# Read the list whole: under pipefail, `| grep -q` can kill the writer with
# SIGPIPE and turn a match into "not published".
published=false
while read -r ref; do
  if [ -n "$ref" ] && [ "$ref" != refs/remotes/origin/HEAD ]; then published=true; fi
done <<<"$(git for-each-ref --format='%(refname)' --contains "$head" refs/remotes/origin/)"
if "$published"; then
  dev_origin_record "$head" "$(shasum -a 256 "$placed" | cut -d' ' -f1)"
  echo "deploy-local: development placement record names ${head:0:7}"
else
  dev_origin_record "" ""
  echo "deploy-local: ${head:0:7} is on no origin branch, so callosum starts without the first-party mark; push a check branch first to get it" >&2
fi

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
  # A failed status read (for example while the supervisor restarts) only
  # means no verdict yet; under pipefail it would otherwise end the deploy and
  # roll back a binary that may be healthy. The deadline still bounds the wait.
  health="$(ck module status callosum | sed -n '1s/.* — //p')" || health=""
  case "$health" in
    "running, healthy") break ;;
    *degraded*|*failing*) fail "callosum reports '${health}' after the restart" ;;
  esac
  sleep 3
done
[ "$health" = "running, healthy" ] || fail "callosum did not report healthy in time (last: ${health:-nothing})"
echo "deploy-local: running build ${head:0:7}, schema $(echo "$provenance" | cut -d' ' -f2), image matches"

# The JSON status carries no pid; the human status line does ("pid N · started").
pid="$(ck module status callosum | sed -n 's/^ *pid \([0-9][0-9]*\) .*/\1/p' | head -1)" || pid=""
[ -n "$pid" ] || fail "could not read callosum's pid"

# The check that hardening works on the running process, not only on the file:
# a debugger attach from this shell must be refused. On a binary without
# hardened runtime it succeeds silently under Developer Mode.
debug_output="$(mktemp "${TMPDIR:-/tmp}/deploy-local-lldb.XXXXXX")"
if lldb --batch -p "$pid" -o "process detach" >"$debug_output" 2>&1 \
  && grep -q "Process ${pid} stopped" "$debug_output"; then
  fail "a debugger attached to callosum (pid ${pid}); hardened runtime is not in effect"
fi
rm -f "$debug_output"
debug_output=""
echo "deploy-local: debugger attach to pid ${pid} refused"

# Informational only: the deploy has passed every check by now, so a failed
# read (a busy or locked store) must not roll it back.
counts="$(sqlite3 "$store" "SELECT (SELECT COUNT(*) FROM roster), (SELECT COUNT(*) FROM dedup_ledger WHERE state = 'admitted')")" || counts=unavailable
echo "deploy-local: roster rows and admitted ledger rows: ${counts}"
# Keep one committed previous binary, replacing it only after all deploy checks
# succeed. Failed deploys never destroy that known recovery option.
if [ -n "$candidate" ]; then
  rm -rf "${backup_root}/previous"
  mv "$candidate" "${backup_root}/previous"
  candidate=""
fi
echo "deploy-local: done"
finished=true
