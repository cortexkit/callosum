#!/usr/bin/env bash
set -euo pipefail
# deploy-local reads the binary from CARGO_TARGET_DIR when it is set, and the
# gate job sets it. Each case uses its own repo's target/, so clear it here.
unset CARGO_TARGET_DIR
root="$(cd "$(dirname "$0")/../.." && pwd)"
mkdir -p "$root/target"
scratch="$(mktemp -d "$root/target/deploy-local-test.XXXXXX")"
trap 'rm -rf "$scratch"' EXIT
real_python="$(command -v python3)"
export CK_TEST_PYTHON="$real_python"
mkdir -p "$scratch/bin"
cat >"$scratch/bin/mock" <<'MOCK'
#!/usr/bin/env bash
set -eu
name="${0##*/}"
case "$name" in
  uname) echo Darwin ;;
  git)
    case "$1" in
      status) [[ "$CK_TEST_CASE" != dirty && "$CK_TEST_CASE" != package* ]] || echo ' M tracked-file' ;;
      symbolic-ref)
        case "$CK_TEST_CASE" in
          task_branch) echo task/example ;;
          detached) exit 1 ;;
          *) echo master ;;
        esac ;;
      rev-list)
        [ "$CK_TEST_CASE" != missing_origin ] || exit 1
        if [ "$CK_TEST_CASE" = ahead ]; then echo 1; else echo 0; fi ;;
      rev-parse) printf '%040d\n' 1 ;;
      for-each-ref)
        [ "$CK_TEST_CASE" != package_unpublished ] || exit 0
        # `ahead` is on no origin branch; origin/HEAD alone must not count.
        echo refs/remotes/origin/HEAD
        [ "$CK_TEST_CASE" = ahead ] || echo refs/remotes/origin/master ;;
    esac ;;
  cargo)
    case "$1" in
      metadata) printf '%s\n' '{"packages":[{"name":"fed-module","version":"0.1.0"}]}' ;;
      tree) printf '%s\n' 'fed-module v0.1.0|' 'fed-base v0.1.0|' 'fed-store v0.1.0|' 'fed-runtime v0.1.0|' 'cortexkit-fed-client v0.1.0|' ;;
      build)
        printf '%s' "${CARGO_ENCODED_RUSTFLAGS:-}" >"$CK_TEST_DIR/rustflags"
        mkdir -p target/release
        cat >target/release/ck-callosum <<'BIN'
#!/bin/sh
# new binary
echo 'ck-callosum 0.1.0 (000000000000)'
BIN
        chmod 755 target/release/ck-callosum ;;
      *) exit 2 ;;
    esac ;;
  rustc) [ "$1" = --print ] && echo '/mock-sysroot' ;;
  nm) : ;;
  otool)
    [ "$1" = -L ] && [ -x "$2" ] || exit 1
    printf '%s:\n\t/usr/lib/libSystem.B.dylib (compatibility version 1.0.0, current version 1.0.0)\n' "$2" ;;
  lldb) exit 1 ;;
  codesign)
    echo "$*" >>"$CK_TEST_DIR/codesign-log"
    case "$CK_TEST_CASE$1" in package*_unsigned--verify) exit 1 ;; esac
    case "$*" in *-dv*) printf 'flags=0x10000(runtime)\nIdentifier=ck-callosum\nTeamIdentifier=TEST\n' >&2 ;; esac ;;
  sleep) : ;;
  ck)
    case "$*" in
      'module restart callosum')
        [ ! -e "$CK_TEST_DIR/disabled" ] || exit 1
        echo restart >>"$CK_TEST_DIR/lifecycle"; touch "$CK_TEST_DIR/restarted" ;;
      '--json module stop callosum')
        echo stop >>"$CK_TEST_DIR/lifecycle"
        case "$CK_TEST_CASE" in
          stop_failed) exit 1 ;;
          stop_unconfirmed)
            echo '{"module_id":"callosum","applied":true,"module":{"enabled":false,"state":"draining"}}'
            exit 0 ;;
          already_stopped)
            # The daemon answers applied:false when the module was already disabled.
            touch "$CK_TEST_DIR/disabled"
            echo '{"module_id":"callosum","applied":false,"module":{"enabled":false,"state":"disabled"}}'
            exit 0 ;;
          migration_during_stop)
            "$CK_TEST_PYTHON" - "$XDG_DATA_HOME/cortexkit/callosum/store.db" <<'PY'
import sqlite3, sys
with sqlite3.connect(sys.argv[1]) as db:
    db.execute("INSERT INTO cortexkit_schema_version VALUES ('fed', 8)")
PY
            ;;
        esac
        touch "$CK_TEST_DIR/disabled"
        echo '{"module_id":"callosum","applied":true,"module":{"enabled":false,"state":"disabled"}}' ;;
      'module start callosum')
        [ -e "$CK_TEST_DIR/disabled" ] || exit 1
        [ "$(<"$HOME/.local/share/cortexkit/bin/ck-callosum")" = 'old binary' ] || exit 1
        echo start >>"$CK_TEST_DIR/lifecycle"; rm "$CK_TEST_DIR/disabled" ;;
      '--json provenance callosum')
        if [ ! -e "$CK_TEST_DIR/restarted" ]; then
          if [ "$CK_TEST_CASE" = no_backup ]; then exit 1; fi
          sha="$(printf '%040d' 2)"
        else sha="$(printf '%040d' 1)"; fi
        printf '{"modules":[{"module_declared":{"build":{"build_git_sha":"%s","store_schema_version":"7"}},"daemon_observed":{"running_image":{"status":"match"}}}]}\n' "$sha" ;;
      'module status callosum')
        if [ "$CK_TEST_CASE" = flaky_reads ] && [ ! -e "$CK_TEST_DIR/status-failed-once" ]; then
          touch "$CK_TEST_DIR/status-failed-once"; exit 1
        fi
        if [[ "$CK_TEST_CASE" = temp || "$CK_TEST_CASE" = master || "$CK_TEST_CASE" = ahead || "$CK_TEST_CASE" = flaky_reads || "$CK_TEST_CASE" = package || "$CK_TEST_CASE" = package_app || "$CK_TEST_CASE" = package_app_x64 ]]; then
          printf 'callosum — running, healthy\n  pid 123 · started\n'
        else printf 'callosum — running, degraded\n  pid 123 · started\n'; fi ;;
    esac ;;
  sqlite3) [ "$CK_TEST_CASE" != flaky_reads ] || exit 1; echo '0|0' ;;
  *) echo "unexpected mock $name $*" >&2; exit 2 ;;
esac
MOCK
chmod +x "$scratch/bin/mock"
for name in uname git cargo rustc nm otool lldb codesign sleep ck sqlite3; do
  ln -s mock "$scratch/bin/$name"
done
failed=0
run_case() {
  export CK_TEST_CASE="$1" CK_TEST_DIR="$scratch/$1"
  local repo="$CK_TEST_DIR/repo" data
  data="$CK_TEST_DIR/home/.local/share/cortexkit/callosum"
  mkdir -p "$repo/scripts/release" "$CK_TEST_DIR/home/.local/share/cortexkit/bin" "$data"
  cp "$root/scripts/deploy-local.sh" "$repo/scripts/deploy-local.sh"
  cp "$root/scripts/release-build.sh" "$repo/scripts/release-build.sh"
  cp "$root/scripts/check-release-binaries.sh" "$repo/scripts/check-release-binaries.sh"
  cp "$root/scripts/release/assets.py" "$root/scripts/release/stores.json" "$repo/scripts/release/"
  # Stands in for Subconscious's record writer in the sibling checkout.
  mkdir -p "$CK_TEST_DIR/subconscious/scripts/fleet/lib"
  cat >"$CK_TEST_DIR/subconscious/scripts/fleet/lib/dev_origin_record.py" <<'PY'
import os, sys
module, commit, digest = sys.argv[1:]
assert module == "callosum"
with open(os.environ["CK_TEST_DIR"] + "/lifecycle", "a") as log:
    log.write(f"record:{commit}\n")
if commit:
    with open(os.environ["CK_TEST_DIR"] + "/record-digest", "w") as out:
        out.write(digest)
PY
  printf 'old binary\n' >"$CK_TEST_DIR/home/.local/share/cortexkit/bin/ck-callosum"
  "$real_python" - "$data/store.db" "$2" "$1" <<'PY'
import sqlite3, sys
with sqlite3.connect(sys.argv[1]) as db:
    db.execute('CREATE TABLE cortexkit_schema_version(namespace TEXT, version INTEGER)')
    db.execute('INSERT INTO cortexkit_schema_version VALUES (?, ?)', ('fed', int(sys.argv[2])))
    if sys.argv[3] == 'harmless_step':
        db.execute('CREATE TABLE cortexkit_schema_needed(namespace TEXT PRIMARY KEY, version INTEGER NOT NULL)')
        db.execute("INSERT INTO cortexkit_schema_needed VALUES ('fed', 7)")
PY
  if [ "$1" = unknown_schema ]; then rm -f "$data/store.db"; fi
  if [ "$1" = temp ]; then
    printf 'victim remains intact\n' >"$CK_TEST_DIR/victim"
    cat >"$CK_TEST_DIR/env" <<'ENV'
if [ -z "${CK_TEST_ENV_ONCE:-}" ]; then
  export CK_TEST_ENV_ONCE=1
  attacker="/tmp/deploy-local-lldb.$$"
  ln -s "$CK_TEST_DIR/victim" "$attacker" || exit 99
  printf '%s' "$attacker" >"$CK_TEST_DIR/attacker-path"
fi
ENV
  else : >"$CK_TEST_DIR/env"; fi
  local status=0 arguments=()
  case "$1" in package*)
    # The checkout itself is unfit for a build: a package must not care.
    local arch=arm64
    case "$1" in package_app_x64*) arch=x64 ;; esac
    local package="$CK_TEST_DIR/packages/ck-callosum-darwin-$arch.zip"
    mkdir -p "$CK_TEST_DIR/packages/content"
    cat >"$CK_TEST_DIR/packages/content/ck-callosum" <<'BIN'
#!/bin/sh
# packaged binary
printf '{"provenance":{"build_git_sha":"%040d"}}\n' 1
BIN
    chmod 755 "$CK_TEST_DIR/packages/content/ck-callosum"
    (cd "$CK_TEST_DIR/packages/content" && "$real_python" -c '
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as package:
    package.write("ck-callosum")
' "$package")
    (cd "$CK_TEST_DIR/packages" && shasum -a 256 "$(basename "$package")" >"$package.sha256")
    if [[ "$1" = package_app* ]]; then
      mkdir -p "$CK_TEST_DIR/packages/app-content/Connected Devices.app/Contents/MacOS" \
        "$CK_TEST_DIR/packages/app-content/Connected Devices.app/Contents/Resources"
      cp "$CK_TEST_DIR/packages/content/ck-callosum" \
        "$CK_TEST_DIR/packages/app-content/Connected Devices.app/Contents/MacOS/ck-callosum"
      printf 'plist\n' >"$CK_TEST_DIR/packages/app-content/Connected Devices.app/Contents/Info.plist"
      printf 'notices\n' >"$CK_TEST_DIR/packages/app-content/Connected Devices.app/Contents/Resources/THIRD-PARTY-NOTICES.md"
      (cd "$CK_TEST_DIR/packages/app-content" && "$real_python" -c '
import os, sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as package:
    for root, _, names in os.walk("Connected Devices.app"):
        for name in names:
            path = os.path.join(root, name)
            package.write(path, path)
' "$package")
      (cd "$CK_TEST_DIR/packages" && shasum -a 256 "$(basename "$package")" >"$package.sha256")
    fi
    if [ "$1" = package_changed ]; then printf 'x' >>"$package"; fi
    arguments=(--package "$package") ;;
  esac
  local sign_identity=TEST
  HOME="$CK_TEST_DIR/home" XDG_DATA_HOME="$CK_TEST_DIR/home/.local/share" \
    CK_CALLOSUM_SIGN_IDENTITY="$sign_identity" BASH_ENV="$CK_TEST_DIR/env" \
    PATH="$scratch/bin:$PATH" bash "$repo/scripts/deploy-local.sh" ${arguments[@]+"${arguments[@]}"} >"$CK_TEST_DIR/output" 2>&1 || status=$?
  if [ -e "$CK_TEST_DIR/attacker-path" ]; then rm -f "$(<"$CK_TEST_DIR/attacker-path")"; fi
  local test_name
  case "$1" in
    master|ahead)
      test_name="deploy_local_accepts_$1"
      if [ "$status" != 0 ] || [ ! -f "$repo/target/release/ck-callosum" ]; then
        echo "FAIL $test_name: clean local master did not deploy"; failed=1; return
      fi
      if ! grep -q -- '--remap-path-prefix=.*=/callosum' "$CK_TEST_DIR/rustflags" \
        || ! grep -q -- '--remap-path-prefix=.*=/cargo' "$CK_TEST_DIR/rustflags"; then
        echo "FAIL $test_name: deploy build did not remap build paths"; failed=1; return
      fi
      if [ "$1" = ahead ] && ! grep -q "isn't pushed yet" "$CK_TEST_DIR/output"; then
        echo "FAIL $test_name: unpushed commit warning missing"; failed=1; return
      fi
      local placed_digest expected
      placed_digest="$(shasum -a 256 "$CK_TEST_DIR/home/.local/share/cortexkit/bin/ck-callosum" | cut -d' ' -f1)"
      if [ "$1" = master ]; then
        # A published commit gets a record naming it and the placed program,
        # written before the restart that makes the daemon read it.
        expected="$(printf 'record:%040d\nrestart' 1)"
        if [ "$(<"$CK_TEST_DIR/lifecycle")" != "$expected" ] || [ "$(<"$CK_TEST_DIR/record-digest")" != "$placed_digest" ]; then
          echo "FAIL $test_name: no development placement record for the placed program before the restart"; failed=1; return
        fi
      elif [ "$(<"$CK_TEST_DIR/lifecycle")" != "$(printf 'record:\nrestart')" ] \
        || ! grep -q 'on no origin branch' "$CK_TEST_DIR/output"; then
        echo "FAIL $test_name: an unpublished commit kept or wrote a development placement record"; failed=1; return
      fi ;;
    package|package_app|package_app_x64)
      test_name="deploy_local_places_a_$1_without_building"
      if [ "$status" != 0 ] || [ -e "$repo/target" ] \
        || ! grep -q 'packaged binary' "$CK_TEST_DIR/home/.local/share/cortexkit/bin/ck-callosum" \
        || [ "$(<"$CK_TEST_DIR/lifecycle")" != "$(printf 'record:%040d\nrestart' 1)" ]; then
        echo "FAIL $test_name: the packaged program wasn't placed, or something was built"; failed=1; return
      fi ;;
    package_*)
      test_name="deploy_local_refuses_$1"
      if [ "$status" = 0 ] || [ -e "$CK_TEST_DIR/lifecycle" ] \
        || [ "$(<"$CK_TEST_DIR/home/.local/share/cortexkit/bin/ck-callosum")" != 'old binary' ]; then
        echo "FAIL $test_name: an unfit package was placed"; failed=1; return
      fi
      if [ "$1" = package_app_x64_unsigned ] && ! grep -Fq "the packaged app's signature isn't valid" "$CK_TEST_DIR/output"; then
        echo "FAIL $test_name: expected the invalid signature error"; failed=1; return
      fi ;;
    flaky_reads)
      test_name=deploy_local_tolerates_failed_informational_reads
      if [ "$status" != 0 ] || ! grep -q 'new binary' "$CK_TEST_DIR/home/.local/share/cortexkit/bin/ck-callosum" \
        || ! grep -q 'admitted ledger rows: unavailable' "$CK_TEST_DIR/output" || [ ! -e "$CK_TEST_DIR/status-failed-once" ]; then
        echo "FAIL $test_name: a failed status or count read rolled back a healthy deploy"; failed=1; return
      fi ;;
    dirty|task_branch|detached|missing_origin)
      test_name="deploy_local_refuses_$1"
      if [ "$status" = 0 ] || [ -f "$repo/target/release/ck-callosum" ]; then
        echo "FAIL $test_name: unsafe checkout reached build"; failed=1; return
      fi ;;
    temp)
      test_name=deploy_local_debug_output_does_not_follow_attacker_path
      if [ "$status" != 0 ] || [ "$(<"$CK_TEST_DIR/victim")" != 'victim remains intact' ]; then
        echo "FAIL $test_name: debugger output followed attacker path or deploy failed"; failed=1; return
      fi ;;
    same_schema|already_stopped|harmless_step)
      test_name=deploy_local_failed_health_restores_previous_binary
      if [ "$1" = harmless_step ]; then test_name=deploy_local_rollback_accepts_a_newer_store_that_the_backup_can_use; fi
      if [ "$1" = already_stopped ]; then test_name=deploy_local_rollback_accepts_an_already_stopped_module; fi
      if [ "$status" = 0 ] || [ "$(<"$CK_TEST_DIR/home/.local/share/cortexkit/bin/ck-callosum")" != 'old binary' ] \
        || [ "$(<"$CK_TEST_DIR/lifecycle")" != "$(printf 'record:%040d\nrestart\nstop\nrecord:\nstart' 1)" ]; then
        echo "FAIL $test_name: rollback must stop the candidate, remove its record, then restore and start the previous binary"; failed=1; return
      fi ;;
    migration_during_stop|stop_failed|stop_unconfirmed)
      test_name="deploy_local_rollback_refused_$1"
      if [ "$status" = 0 ] || ! grep -q 'new binary' "$CK_TEST_DIR/home/.local/share/cortexkit/bin/ck-callosum" \
        || [ "$(<"$CK_TEST_DIR/lifecycle")" != "$(printf 'record:%040d\nrestart\nstop' 1)" ]; then
        echo "FAIL $test_name: rollback replaced or started a binary without a safe stopped schema"; failed=1; return
      fi
      local reason='could not confirm callosum is stopped'
      if [ "$1" = migration_during_stop ]; then reason='the store needs schema 8, and the backup supports 7'; fi
      if ! grep -q "rollback refused: $reason" "$CK_TEST_DIR/output"; then
        echo "FAIL $test_name: refusal did not name the failed guard"; failed=1; return
      fi ;;
    advanced_schema|no_backup|unknown_schema)
      test_name="deploy_local_rollback_refused_$1"
      if [ "$status" = 0 ] || ! grep -q 'new binary' "$CK_TEST_DIR/home/.local/share/cortexkit/bin/ck-callosum" || ! grep -q 'rollback refused:' "$CK_TEST_DIR/output"; then
        echo "FAIL $test_name: unsafe or unavailable rollback not explicitly refused"; failed=1; return
      fi ;;
  esac
  echo "PASS $test_name"
}
run_case temp 7
run_case same_schema 7
run_case already_stopped 7
run_case harmless_step 8
run_case migration_during_stop 7
run_case stop_failed 7
run_case stop_unconfirmed 7
run_case advanced_schema 8
run_case no_backup 7
# If the store can't be read, its schema version is unknown, and rollback must
# refuse. Treating it as version 0 would let any old binary pass the "store not
# newer than backup" check and start against a store it can't open.
run_case unknown_schema 7
run_case master 7
run_case ahead 7
# A status read that fails once while the daemon restarts, and a row count the
# store refuses, are not deploy failures.
run_case flaky_reads 7
run_case dirty 7
run_case task_branch 7
run_case detached 7
run_case missing_origin 7
run_case package 7
run_case package_app 7
run_case package_app_x64 7
run_case package_changed 7
run_case package_unsigned 7
run_case package_app_unsigned 7
run_case package_app_x64_unsigned 7
run_case package_unpublished 7
[ "$failed" = 0 ]
echo 'deploy-local: 23 mocked tests passed'
