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
EXCEPTIONS = {}

if sys.argv[1:] not in ([], ["--counts"]):
    sys.exit("usage: scripts/check-file-size.sh [--counts]")
show_counts = sys.argv[1:] == ["--counts"]

cfg_test = re.compile(r"^\s*#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]\s*$")
module = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{")
generated = re.compile(r"^\s*//\s*(?:@generated\b|(?:automatically |auto-)?generated\b)", re.I)
raw_string = re.compile(r'(?:br|r)(#*)"')
char_literal = re.compile(r"'(?:[^'\\\n]|\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|[^\n]))'")


def code_braces(source):
    """Yield structural braces, ignoring Rust comments and literal contents."""
    i = 0
    while i < len(source):
        if source.startswith("//", i):
            end = source.find("\n", i + 2)
            i = len(source) if end == -1 else end + 1
        elif source.startswith("/*", i):
            depth = 1
            i += 2
            while i < len(source) and depth:
                if source.startswith("/*", i):
                    depth += 1
                    i += 2
                elif source.startswith("*/", i):
                    depth -= 1
                    i += 2
                else:
                    i += 1
        elif source[i] in "br" and (match := raw_string.match(source, i)):
            delimiter = '"' + match[1]
            end = source.find(delimiter, match.end())
            i = len(source) if end == -1 else end + len(delimiter)
        elif source[i] == '"':
            i += 1
            while i < len(source):
                if source[i] == "\\":
                    i += 2
                elif source[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
        elif source[i] == "'" and (match := char_literal.match(source, i)):
            # A lifetime has no closing quote; leave its following brace structural.
            i = match.end()
        else:
            if source[i] in "{}":
                yield i, source[i]
            i += 1


def production_lines(lines):
    count = 0
    i = 0
    while i < len(lines):
        if cfg_test.match(lines[i]) and i + 1 < len(lines) and module.match(lines[i + 1]):
            i += 1
            depth = 0
            source = "\n".join(lines[i:])
            for offset, brace in code_braces(source):
                depth += 1 if brace == "{" else -1
                if depth == 0:
                    i += source.count("\n", 0, offset) + 1
                    break
            else:
                i = len(lines)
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
