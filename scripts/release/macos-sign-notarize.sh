#!/usr/bin/env bash
# Notarize the signed archive; only the final ZIP is checksummed.
set -euo pipefail

die() { printf 'macos-sign-notarize.sh: %s\n' "$*" >&2; exit 1; }
verify_hardened() {
    local binary=$1 info flags entitlements
    codesign --verify --strict "$binary"
    info=$(codesign -d --verbose=4 "$binary" 2>&1)
    info=$'\n'"$info"$'\n'
    [[ "$info" == *$'\nIdentifier=ck-callosum\n'* ]] || die "$binary: wrong signing identifier"
    [[ "$info" == *$'\nAuthority=Developer ID Application:'* ]] || die "$binary: not signed with Developer ID Application"
    flags=$(printf '%s\n' "$info" | sed -n 's/^CodeDirectory .*flags=0x[0-9a-f]*(\([^)]*\)).*/\1/p')
    [[ ",$flags," == *,runtime,* ]] || die "$binary: hardened runtime is missing"
    entitlements=$(codesign -d --entitlements - --xml "$binary" 2>/dev/null)
    [[ -z "$entitlements" ]] || die "$binary: signed with entitlements; expected none"
}

if [[ "${1:-}" == verify ]]; then
    verify_hardened "${2:?binary to verify is required}"
    exit
fi

source_dir="${1:?usage: $0 <source-dir> <asset-dir> <darwin-target>}"
asset_dir="${2:?asset directory is required}"
target="${3:?darwin target is required}"
[[ "$target" == darwin-arm64 ]] || die "not a supported macOS target: $target"
: "${APP_STORE_CONNECT_API_KEY_PATH:?App Store Connect API key path is required}"
: "${APP_STORE_CONNECT_API_KEY_ID:?App Store Connect API key ID is required}"
: "${APP_STORE_CONNECT_API_ISSUER_ID:?App Store Connect API issuer ID is required}"
[[ -r "$APP_STORE_CONNECT_API_KEY_PATH" ]] || die "App Store Connect API key is not readable"

# Apple Development signatures cannot be notarized. Refuse to pick among
# multiple valid Developer ID Application identities in the release keychain.
identities=$(security find-identity -v -p codesigning)
identity=$(printf '%s\n' "$identities" | awk -F'"' '$2 ~ /^Developer ID Application:/ { print $2 }')
[[ -n "$identity" && "$identity" != *$'\n'* ]] || die "requires exactly one valid Developer ID Application signing identity"

binary="$source_dir/ck-callosum"
codesign --force --options runtime --timestamp --sign "$identity" --identifier ck-callosum "$binary"
verify_hardened "$binary"
python=${PYTHON:-python3}
script_dir=$(cd "$(dirname "$0")" && pwd)
"$python" "$script_dir/assets.py" pack "$source_dir" "$asset_dir" "$target"

archive="$asset_dir/ck-callosum-$target.zip"
result=$(xcrun notarytool submit "$archive" \
    --key "$APP_STORE_CONNECT_API_KEY_PATH" \
    --key-id "$APP_STORE_CONNECT_API_KEY_ID" \
    --issuer "$APP_STORE_CONNECT_API_ISSUER_ID" \
    --output-format json --wait)
printf '%s\n' "$result"
status=$(printf '%s\n' "$result" | "$python" -c 'import json,sys; print(json.load(sys.stdin)["status"])')
[[ "$status" == Accepted ]] || die "notarization was not accepted for $archive"
# A ZIP cannot carry a stapled ticket. Gatekeeper can look it up online.
