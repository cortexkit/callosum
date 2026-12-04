#!/usr/bin/env bash
# Build the production binary and confirm the version stamped by build.rs.
set -euo pipefail
cd "$(dirname "$0")/.."

die() { printf 'release-build.sh: %s\n' "$*" >&2; exit 1; }
python=${PYTHON:-python3}
assets=scripts/release/assets.py
revision=$(git rev-parse HEAD)
[[ "$revision" == "${RELEASE_REVISION:-$revision}" ]] || die "expected $RELEASE_REVISION, checked out $revision"
dirty=$(git status --porcelain --untracked-files=all)
[[ -z "$dirty" ]] || die "refusing to build from a dirty tree: commit the source first"

if [[ ${RELEASE_TAG+x} ]]; then
    version=$("$python" "$assets" release-version --tag "$RELEASE_TAG")
else
    version=$("$python" "$assets" release-version)
fi
[[ "$version" == "${RELEASE_VERSION:-$version}" ]] || die "expected version $RELEASE_VERSION, found $version"
"$python" "$assets" check-features

platform=$(uname -s)
release_dir="${CARGO_TARGET_DIR:-target}/release"
build=(build --locked --release)
if [[ "$platform" == Linux ]]; then
    rust_target=${RUST_TARGET:-$(rustc -vV | awk '/^host: / { print $2 }')}
    [[ -n "$rust_target" ]] || die "could not determine the Linux Rust target"
    # Pin the linker sysroot so C dependencies cannot pick up the runner's glibc.
    build=(zigbuild --locked --release --target "$rust_target.2.28")
    release_dir="${CARGO_TARGET_DIR:-target}/$rust_target/release"
fi

echo "Building ck-callosum $version at $revision"
CARGO_PROFILE_RELEASE_DEBUG=0 CARGO_PROFILE_RELEASE_STRIP=debuginfo \
    cargo "${build[@]}" --no-default-features -p fed-module --bin ck-callosum

after_revision=$(git rev-parse HEAD)
dirty=$(git status --porcelain --untracked-files=all)
[[ "$after_revision" == "$revision" && -z "$dirty" ]] || die "the checkout changed during the build; expected clean $revision"

binary="$release_dir/ck-callosum"
case "$platform" in
    MINGW*|MSYS*|CYGWIN*) binary+=.exe ;;
esac
bash scripts/check-release-binaries.sh "$binary"
"$python" "$assets" verify-binary "$binary" "$version" "$revision"
