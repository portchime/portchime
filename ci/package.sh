#!/usr/bin/env bash
set -euo pipefail

work=$(mktemp -d /tmp/portchime-package.XXXXXXXX)
trap 'rm -rf "$work"' EXIT
export CARGO_NET_OFFLINE=true
dist="$PWD/target/dist"
licenses="$PWD/ci/licenses.py"

package=(cargo package --locked -p portchime --target-dir "$work/target")
if [[ -z ${CI:-} ]]; then
    package+=(--allow-dirty)
fi
"${package[@]}"

# Compare the actual archive, including metadata added by Cargo. Keep the
# versioned prefix so an unexpected second directory cannot pass the check.
archives=("$work"/target/package/portchime-*.crate)
[[ ${#archives[@]} == 1 ]]
crate=${archives[0]}
name=$(basename "$crate" .crate)
export LC_ALL=C
tar -tzf "$crate" | sort > "$work/files"
diff -u - "$work/files" <<FILES
$name/.cargo_vcs_info.json
$name/Cargo.lock
$name/Cargo.toml
$name/Cargo.toml.orig
$name/LICENSE
$name/MUSL-COPYRIGHT
$name/README.md
$name/THIRD-PARTY.txt
$name/src/client/mod.rs
$name/src/config.rs
$name/src/desktop_cli.rs
$name/src/forward/desktop.rs
$name/src/forward/mod.rs
$name/src/host/code.rs
$name/src/host/desktop.rs
$name/src/host/grant_tests.rs
$name/src/host/identity.rs
$name/src/host/load_tests.rs
$name/src/host/mod.rs
$name/src/host/pairing_tests.rs
$name/src/host/paths.rs
$name/src/host/reconnect_tests.rs
$name/src/lib.rs
$name/src/main.rs
$name/src/pair_cli.rs
$name/src/pairing/mod.rs
$name/src/pairing/server.rs
$name/src/policy/mod.rs
$name/src/protocol/mod.rs
$name/src/protocol/pairing.rs
$name/src/protocol/session.rs
$name/src/state/grants.rs
$name/src/state/mod.rs
$name/src/transport/mod.rs
$name/src/transport/pairing.rs
$name/src/transport/relay_tests.rs
$name/tests/cli.rs
$name/tests/forward.rs
$name/tests/grants.rs
$name/tests/pairing.rs
$name/tests/profile.rs
$name/tests/transport.rs
$name/tests/transport/support.rs
FILES

# Install only what Cargo would publish, without access to the workspace manifest.
cp rust-toolchain.toml "$work/"
cd "$work"
mkdir source
tar -xzf "$crate" -C source --strip-components=1
# Check the lockfile in the published crate, which Cargo resolves separately.
(cd source && python3 "$licenses") > notices
diff -u source/THIRD-PARTY.txt notices
install=(cargo install --locked --path source --root "$work/install" --target-dir "$work/build")
target=${1:-}
if [[ -n $target ]]; then
    shift
    install+=(--target "$target")
fi
"${install[@]}"
executable="$work/install/bin/portchime"

case "$target" in
    aarch64-apple-darwin) asset=portchime-macos-arm64 ;;
    x86_64-unknown-linux-musl) asset=portchime-linux-x86_64 ;;
    *) asset= ;;
esac
if [[ -n $asset ]]; then
    mv "$executable" "$work/$asset"
    executable="$work/$asset"
fi

# An optional runner allows testing a cross-compiled binary locally.
cli=("$@" "$executable")
"${cli[@]}" --version | diff -u - <(echo "portchime ${name#portchime-}")
"${cli[@]}" --licenses > LICENSES.txt
test -s LICENSES.txt
"${cli[@]}" init
test -f portchime.yaml
"${cli[@]}" config check
cat > edited.yaml <<'YAML'
services:
  web: "[::1]:8080"
  code: "127.0.0.1:3773"
YAML
cp edited.yaml portchime.yaml
if "${cli[@]}" init 2>error; then
    echo "init accepted an existing configuration" >&2
    exit 1
fi
cmp edited.yaml portchime.yaml

"${cli[@]}" config check 2>&1 | diff -u - <(echo 'Valid configuration (2 services)')
"${cli[@]}" config show 2>&1 | diff -u - <(printf '%s\n' 'code -> [redacted]' 'web -> [redacted]')

echo '  bad: "private-value"' >> portchime.yaml
for action in check show; do
    if "${cli[@]}" config "$action" >output 2>error; then
        echo "config $action accepted an invalid service" >&2
        exit 1
    fi
    if [[ -s output ]] || ! grep -Fq 'portchime.yaml' error || grep -Eq 'private-value|127\.0\.0\.1|::1' error; then
        echo "config $action must report only a redacted error" >&2
        exit 1
    fi
done

if [[ -n $asset ]]; then
    mkdir -p "$dist"
    mv "$executable" LICENSES.txt "$dist/"
fi
