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
elif [[ "$platform" == Darwin && ${RELEASE_TARGET:-} == darwin-x64 ]]; then
    [[ ${RUST_TARGET:-} == x86_64-apple-darwin ]] || die "darwin-x64 requires RUST_TARGET=x86_64-apple-darwin"
    build+=(--target "$RUST_TARGET")
    release_dir="${CARGO_TARGET_DIR:-target}/$RUST_TARGET/release"
fi

# Panic locations can carry absolute source paths from the build machine. Cargo
# home may not exist yet on a fresh runner, but it still needs a remapping rule.
repo_root=$(pwd -P)
cargo_home=${CARGO_HOME:-$HOME/.cargo}
rust_library="$(rustc --print sysroot | tr -d '\r')/lib/rustlib/src/rust/library"
rustflags=()
if [[ ${CARGO_ENCODED_RUSTFLAGS+x} ]]; then
    IFS=$'\x1f' read -r -a rustflags <<< "$CARGO_ENCODED_RUSTFLAGS"
elif [[ -n ${RUSTFLAGS:-} ]]; then
    read -r -a rustflags <<< "$RUSTFLAGS"
fi
suffix=""
case "$platform" in
    MINGW*|MSYS*|CYGWIN*)
        suffix=.exe
        # Setting CARGO_ENCODED_RUSTFLAGS replaces the target rustflags from
        # .cargo/config.toml, so static CRT linking must be repeated here.
        rustflags+=(-C target-feature=+crt-static)
        repo_root=$(cygpath -am "$repo_root")
        cargo_home=$(cygpath -am "$cargo_home")
        rust_library=$(cygpath -am "$rust_library")
        export MSYS2_ENV_CONV_EXCL="${MSYS2_ENV_CONV_EXCL:+$MSYS2_ENV_CONV_EXCL;}CARGO_ENCODED_RUSTFLAGS"
        ;;
esac
remap_rust_path() {
    rustflags+=("--remap-path-prefix=$1=$2")
    if [[ -n "$suffix" ]]; then
        rustflags+=("--remap-path-prefix=${1//\//\\}=$2")
    fi
}
remap_rust_path "$repo_root" /callosum
remap_rust_path "$cargo_home" /cargo
remap_rust_path "$rust_library" /rust/library
# Unit separators keep paths containing spaces in single rustc arguments.
encoded_flags=$(IFS=$'\x1f'; printf '%s' "${rustflags[*]}")

echo "Building ck-callosum $version at $revision"
CARGO_PROFILE_RELEASE_DEBUG=0 CARGO_PROFILE_RELEASE_STRIP=debuginfo \
    CARGO_ENCODED_RUSTFLAGS="$encoded_flags" \
    cargo "${build[@]}" --no-default-features -p fed-module --bin ck-callosum

after_revision=$(git rev-parse HEAD)
dirty=$(git status --porcelain --untracked-files=all)
[[ "$after_revision" == "$revision" && -z "$dirty" ]] || die "the checkout changed during the build; expected clean $revision"

binary="$release_dir/ck-callosum$suffix"
bash scripts/check-release-binaries.sh "$binary"
"$python" "$assets" verify-binary "$binary" "$version" "$revision"
