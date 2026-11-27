#!/usr/bin/env bash
# Refuse test-only fault hooks and retained debug information in the production image.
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
case "$(uname -s)" in
    Darwin)
        # Cargo may succeed even if stripping failed. Mach-O debug-map entries
        # name object files on the build machine, so reject them explicitly.
        debug=$(nm -a "$binary" | awk '$2 == "-" || /[[:space:]]OSO[[:space:]]/')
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
echo "$binary: no test fault hooks or debug information found"
