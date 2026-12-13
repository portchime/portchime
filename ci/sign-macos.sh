#!/usr/bin/env bash
set -euo pipefail
umask 077

: "${MACOS_P12_BASE64:?}" "${MACOS_P12_PASSWORD:?}" "${NOTARY_KEY_BASE64:?}"
: "${NOTARY_KEY_ID:?}" "${NOTARY_ISSUER_ID:?}" "${RUNNER_TEMP:?}" "${TAG:?}"
bundle="portchime-${TAG#v}-aarch64-apple-darwin"
archive="$RUNNER_TEMP/unsigned/$bundle.tar.gz"
work=$(mktemp -d "$RUNNER_TEMP/sign.XXXXXXXX")
keychain="$work/signing.keychain-db"
search_list=()
security list-keychains -d user > "$work/search-list"
while IFS= read -r item; do
    search_list+=("$item")
done < <(sed -n 's/^[[:space:]]*"\(.*\)"$/\1/p' "$work/search-list")
[[ ${#search_list[@]} -gt 0 ]]
restore_keychains() {
    security list-keychains -d user -s "${search_list[@]}" || return 1
    security delete-keychain "$keychain"
}
cleanup() {
    if [[ -f $keychain ]]; then
        restore_keychains || echo "Could not restore the runner keychains" >&2
    fi
    rm -rf "$work"
}
trap cleanup EXIT
cd "$work"

# Copy only the three release files. Never unpack archive paths into the keychain directory.
stage="$work/$bundle"
mkdir "$stage"
for file in portchime README.md LICENSE; do
    tar -xOzf "$archive" "$bundle/$file" > "$stage/$file"
    test -s "$stage/$file"
done
binary="$stage/portchime"
chmod 755 "$stage" "$binary"
chmod 644 "$stage/README.md" "$stage/LICENSE"

printf '%s' "$MACOS_P12_BASE64" | base64 --decode > signing.p12
printf '%s' "$NOTARY_KEY_BASE64" | base64 --decode > AuthKey.p8
unset MACOS_P12_BASE64 NOTARY_KEY_BASE64
password=$(openssl rand -hex 32)
security create-keychain -p "$password" "$keychain"
security unlock-keychain -p "$password" "$keychain"
security import signing.p12 -k "$keychain" -P "$MACOS_P12_PASSWORD" -T /usr/bin/codesign -x
unset MACOS_P12_PASSWORD
rm signing.p12
security set-key-partition-list -S apple-tool:,apple: -s -k "$password" "$keychain" >/dev/null
unset password

# An explicit find-identity lookup can succeed even when codesign cannot see the
# temporary keychain through the runner's search list.
security list-keychains -d user -s "$keychain" "${search_list[@]}"
identity=$(security find-identity -v -p codesigning "$keychain" |
    awk '/"Developer ID Application: Seeded Solutions LLC \(/ {print $2}')
if [[ ! $identity =~ ^[[:xdigit:]]{40}$ ]]; then
    echo "Expected one valid Seeded Solutions LLC Developer ID Application identity." >&2
    exit 1
fi
codesign --force --sign "$identity" --identifier com.portchime.cli \
    --options runtime --timestamp "$binary"
restore_keychains
codesign --verify --strict "$binary"
cdhash=$(codesign -d --verbose=4 "$binary" 2>&1 | sed -n 's/^CDHash=//p')
[[ $cdhash =~ ^[[:xdigit:]]{40}$ ]]

# Apple accepts ZIP submissions and publishes tickets for standalone executables online.
zip -q -X -j "$bundle.zip" "$binary"
notary() {
    xcrun notarytool "$@" --key "$work/AuthKey.p8" --key-id "$NOTARY_KEY_ID" --issuer "$NOTARY_ISSUER_ID"
}
submission=$(notary submit "$bundle.zip" --output-format json |
    jq -er '.id | select(type == "string" and length > 0)')
echo "Apple notarization submission $submission"
if ! notary wait "$submission" --timeout 45m --output-format json; then
    notary log "$submission" | jq '{status, statusSummary, issues}' || true
    exit 1
fi
notary log "$submission" > report.json
jq '{status, statusSummary, issues}' report.json
digest=$(shasum -a 256 "$bundle.zip" | awk '{print $1}')
jq -e --arg id "$submission" --arg sha "$digest" --arg hash "$cdhash" '
    .status == "Accepted" and .jobId == $id and .sha256 == $sha and
    any(.ticketContents[]; .arch == "arm64" and .cdhash == $hash)
' report.json >/dev/null || {
    echo "Apple did not issue a matching ticket for the signed CLI." >&2
    exit 1
}

mkdir "$RUNNER_TEMP/signed"
COPYFILE_DISABLE=1 tar -czf "$RUNNER_TEMP/signed/$bundle.tar.gz" "$bundle"
