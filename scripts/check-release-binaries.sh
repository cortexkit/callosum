#!/usr/bin/env bash
# Refuse test hooks, retained debug info and unsupported runtime library dependencies.
set -euo pipefail

binary="${1:?usage: $0 <ck-callosum-binary>}"
[[ -s "$binary" ]] || { echo "missing or empty release binary: $binary" >&2; exit 1; }

# Search bytes directly so the check does not depend on a platform's strings tool.
"${PYTHON:-python3}" - "$binary" <<'PY'
from pathlib import Path
import sys

binary = Path(sys.argv[1])
# The store's roster-read failure branch is compiled only with fault-hooks.
marker = b"fault hook rejected roster read"
if marker in binary.read_bytes():
    sys.exit(f"{binary}: contains the fault-hooks marker {marker.decode('ascii')!r}")
PY

export LC_ALL=C
platform=$(uname -s)
case "$platform" in
    Darwin)
        # Cargo may succeed even if stripping failed. Mach-O debug-map entries
        # name object files on the build machine, so reject them explicitly.
        debug=$(nm -a "$binary" | awk '$2 == "-" || /[[:space:]]OSO[[:space:]]/')
        # A runner may have Homebrew or other libraries that a user's Mac lacks.
        # Skip the binary path on the first line and check the library paths below it.
        non_system=$(otool -L "$binary" | awk 'NR > 1 {
            sub(/^[[:space:]]+/, "")
            if ($0 !~ /^\/(usr\/lib|System\/Library)\// || $0 ~ /\/\.\.?\//) print
        }')
        if [[ -n "$non_system" ]]; then
            echo "$binary: links to non-system macOS libraries: $non_system" >&2
            exit 1
        fi
        ;;
    Linux|MINGW*|MSYS*|CYGWIN*)
        reader=objdump
        # The Windows x64 image has LLVM; the ARM64 image ships GNU binutils.
        if command -v llvm-objdump >/dev/null 2>&1; then
            reader=llvm-objdump
        fi
        debug=$("$reader" -h "$binary" | awk '$2 ~ /^(\.(z?debug_|stab)|__debug_)/')
        ;;
    *) echo "unsupported platform for release binary inspection" >&2; exit 1 ;;
esac
if [[ -n "$debug" ]]; then
    echo "$binary: retained debug information: $debug" >&2
    exit 1
fi

if [[ "$platform" == Linux ]]; then
    "${PYTHON:-python3}" - "$binary" <<'PY'
import re
import subprocess
import sys

binary = sys.argv[1]
version_info = subprocess.check_output(
    ["readelf", "--wide", "--version-info", "--", binary], text=True,
)
# readelf prints Name before Flags for requirements; definitions are exports.
versions = re.findall(r"^\s*0x[0-9a-f]+:\s+Name: GLIBC_([0-9]+(?:\.[0-9]+)+)\s+Flags:", version_info, re.M)
required = max((tuple(map(int, version.split("."))) for version in versions), default=None)
if required is not None:
    version = "GLIBC_" + ".".join(map(str, required))
    if required > (2, 28):
        sys.exit(f"{binary}: requires {version}, exceeds GLIBC_2.28")
    print(f"{binary}: requires {version} (limit GLIBC_2.28)")
PY
fi
echo "$binary: no test fault hooks or debug information found"
