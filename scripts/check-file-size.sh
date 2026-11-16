#!/usr/bin/env bash
# Check tracked hand-written Rust sources, excluding inline test modules.
set -euo pipefail
cd "$(dirname "$0")/.."

python3 - "$@" <<'PY'
import pathlib
import re
import subprocess
import sys

# Keep ceilings at the current count; lower them when an exception shrinks.
EXCEPTIONS = {
    "crates/fed-core/src/session.rs": (
        8340,
        "Noise session driver; split by area (hello, record pump, close) when next changed",
    ),
}

if sys.argv[1:] not in ([], ["--counts"]):
    sys.exit("usage: scripts/check-file-size.sh [--counts]")
show_counts = sys.argv[1:] == ["--counts"]

cfg_test = re.compile(r"^\s*#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]\s*$")
module = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{")
generated = re.compile(r"^\s*//\s*(?:@generated\b|(?:automatically |auto-)?generated\b)", re.I)


def production_lines(lines):
    count = 0
    i = 0
    while i < len(lines):
        if cfg_test.match(lines[i]) and i + 1 < len(lines) and module.match(lines[i + 1]):
            i += 1
            depth = 0
            while i < len(lines):
                # Braces in strings or comments are rare; they are counted as braces too.
                depth += lines[i].count("{") - lines[i].count("}")
                i += 1
                if depth <= 0:
                    break
        else:
            count += 1
            i += 1
    return count


paths = subprocess.check_output(["git", "ls-files", "-z", "--", "crates/**/*.rs"])
failed = False
counts = []
for raw_path in paths.split(b"\0"):
    if not raw_path:
        continue
    path = pathlib.Path(raw_path.decode())
    if "tests" in path.parts or path.name.endswith(("_tests.rs", "_test.rs", "tests.rs")):
        continue
    if not path.is_file():  # A tracked file may have been deleted in the worktree.
        continue
    lines = path.read_text(encoding="utf-8").splitlines()
    if any(generated.match(line) for line in lines[:20]):
        continue
    count = production_lines(lines)
    name = path.as_posix()
    counts.append((count, name))
    if name in EXCEPTIONS:
        ceiling, reason = EXCEPTIONS[name]
        if count > ceiling:
            print(f"FAIL {name}: {count} lines exceeds ceiling {ceiling}; {reason}")
            failed = True
        elif count < ceiling:
            print(f"REMINDER {name}: {count} lines; lower ceiling {ceiling}; {reason}")
    elif count >= 5000:
        print(f"FAIL {name}: {count} lines (limit: under 5000)")
        failed = True
    elif count > 4500:
        print(f"WARNING {name}: {count} lines (limit: under 5000)")

if show_counts:
    for count, name in sorted(counts, key=lambda item: (-item[0], item[1])):
        print(f"{count} {name}")
sys.exit(1 if failed else 0)
PY
