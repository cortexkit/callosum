#!/usr/bin/env bash
# Nothing under .cortexkit/ may be tracked except the allowed folders and files.
#
# The .cortexkit/ layout tracks only release-notes/, skills/, rules/, WORKER.md and
# top-level .jsonc project settings under .cortexkit/. Check every tracked path,
# including files that an accidental ignore exception might make visible.
#
# First confirm that an internal path is ignored and an allowed one is not.
# If either control or the tracked-file listing fails, report BLIND and exit 2.
#
# Exit 0 clean, 1 a disallowed file is tracked, 2 the check is blind.

set -u
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 2

if ! git check-ignore -q --no-index .cortexkit/internal-docs/designs/control.md; then
  echo "BLIND: .cortexkit/internal-docs/ is not ignored; the .cortexkit block is missing from .gitignore" >&2
  exit 2
fi
if git check-ignore -q --no-index .cortexkit/release-notes/control.md; then
  echo "BLIND: .cortexkit/release-notes/ is ignored; the block's allow lines are missing" >&2
  exit 2
fi

# A temporary file preserves NUL delimiters and the exit status of git ls-files.
if ! tracked="$(mktemp)"; then
  echo "BLIND: cannot create tracked-file listing" >&2
  exit 2
fi
trap 'rm -f "$tracked"' EXIT
if ! git ls-files -z -- .cortexkit > "$tracked"; then
  echo "BLIND: git ls-files failed; tracked files under .cortexkit/ are unknown" >&2
  exit 2
fi
invalid=0
while IFS= read -r -d '' path; do
  case "$path" in
    .cortexkit/release-notes/*|.cortexkit/skills/*|.cortexkit/rules/*|.cortexkit/WORKER.md)
      continue ;;
    .cortexkit/*/*)
      ;;
    .cortexkit/*.jsonc)
      continue ;;
  esac
  if [ "$invalid" -eq 0 ]; then
    echo "tracked files under .cortexkit/ that the layout keeps out of git:" >&2
  fi
  printf '  %q\n' "$path" >&2
  invalid=1
done < "$tracked"
if [ "$invalid" -ne 0 ]; then
  echo "move them to .cortexkit/internal-docs/ (or remove them) and 'git rm --cached' them" >&2
  exit 1
fi
echo "controls hold; no disallowed file is tracked under .cortexkit/"
