#!/usr/bin/env bash
# The sources of the last public version, for the test that updates from it.

# Check out the newest version tag before commit $1 and print the folder. Prints nothing
# if there is no such tag.
previous_public_checkout() {
    local commit="$1" tag dir
    git rev-parse -q --verify "$commit^" >/dev/null || return 0
    tag=$(git tag --list 'v[0-9]*' --merged "$commit^" --sort=-v:refname | sed -n 1p) || return 1
    [[ -n "$tag" ]] || return 0
    # Outside this repository: the build server refuses a checkout inside another one.
    dir="${CALLOSUM_PREVIOUS_DIR:-$HOME/Work/Projects/CortexKit-scratch/callosum-last-public}"
    if [[ -e "$dir" ]]; then
        git -C "$dir" checkout --detach -q "$tag" || return 1
    else
        git worktree add --detach "$dir" "$tag" >/dev/null || return 1
    fi
    (cd "$dir" && pwd -P)
}
