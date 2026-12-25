#!/usr/bin/env bash
set -euo pipefail

work=$(mktemp -d /tmp/portchime-package.XXXXXXXX)
trap 'rm -rf "$work"' EXIT
export CARGO_NET_OFFLINE=true
dist="$PWD/target/dist"
licenses="$PWD/ci/licenses.py"

# The notices follow the workspace lockfile. The lockfile in the published crate
# is a subset, so a crate that is ambiguous here may not be ambiguous there.
python3 "$licenses" | diff -u crates/portchime/THIRD-PARTY.txt -

package=(cargo package --locked -p portchime --target-dir "$work/target")
if [[ -z ${CI:-} ]]; then
    # Skip the extra debug build locally. The release install below always
    # verifies that the extracted archive builds with its own lockfile.
    package+=(--no-verify)
    if [[ -z ${PORTCHIME_TRIAL_COMMIT:-} ]]; then
        package+=(--allow-dirty)
    fi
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
$name/build.rs
$name/src/client/mod.rs
$name/src/client/portable.rs
$name/src/config.rs
$name/src/desktop_cli.rs
$name/src/enrollment/code.rs
$name/src/enrollment/discovery.rs
$name/src/enrollment/discovery/bonjour.rs
$name/src/enrollment/discovery/network.rs
$name/src/enrollment/discovery/tests.rs
$name/src/enrollment/exchange.rs
$name/src/enrollment/exchange/decision.rs
$name/src/enrollment/exchange/pake.rs
$name/src/enrollment/exchange/pake/observe.rs
$name/src/enrollment/exchange/pake/sampler.rs
$name/src/enrollment/exchange/pake/tests.rs
$name/src/enrollment/exchange/tests.rs
$name/src/enrollment/exchange/tests/rejections.rs
$name/src/enrollment/exchange/transcript.rs
$name/src/enrollment/exchange/wire.rs
$name/src/enrollment/mod.rs
$name/src/enrollment/words.txt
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
$name/src/pairing/profile.rs
$name/src/pairing/server.rs
$name/src/policy/mod.rs
$name/src/protocol/mod.rs
$name/src/protocol/pairing.rs
$name/src/protocol/session.rs
$name/src/state/grants.rs
$name/src/state/mod.rs
$name/src/state/shared.rs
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
if [[ -n ${PORTCHIME_TRIAL_COMMIT:-} ]]; then
    dist=${PORTCHIME_TRIAL_DIST:?}
    python3 - "$PORTCHIME_TRIAL_COMMIT" <<'CHECK'
import json
import sys

with open("source/.cargo_vcs_info.json") as metadata:
    git = json.load(metadata)["git"]
if git["sha1"] != sys.argv[1] or git.get("dirty"):
    raise SystemExit("The packaged source does not match the trial commit")
CHECK
fi
install=(cargo install --locked --path source --root "$work/install" --target-dir "$work/build")
creator=
target=${1:-}
if [[ -n $target ]]; then
    shift
    install+=(--target "$target")
fi
if [[ $target == aarch64-apple-darwin ]]; then
    install+=(--features desktop)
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

check_macos_libraries() {
    # Library validation stays enabled when the executable is signed.
    otool -L "$1" | tee "$work/libraries"
    awk 'NR > 1 && $1 !~ /^\/(usr\/lib|System\/Library)\// { bad = 1 }
         END { exit (bad || NR < 2) }' "$work/libraries" || {
        echo "Expected only macOS system libraries in $1" >&2
        exit 1
    }
}

if [[ $target == aarch64-apple-darwin ]]; then
    check_macos_libraries "$executable"
    if [[ ${1:-} == --trial ]]; then
        shift
        # Give the Keychain check a different code hash while keeping the
        # same source, dependency builds, profile format, and desktop features.
        cargo rustc --locked --release --manifest-path source/Cargo.toml --features desktop \
            --bin portchime --target "$target" --target-dir "$work/build" -- -C opt-level=2
        creator="$work/build/$target/release/portchime"
        check_macos_libraries "$creator"
        if cmp -s "$creator" "$executable"; then
            echo "The trial requires two distinct builds" >&2
            exit 1
        fi
    fi
fi

# An optional runner allows testing a cross-compiled binary locally.
cli=("$@" "$executable")
"${cli[@]}" --version | diff -u - <(echo "portchime ${name#portchime-}")
"${cli[@]}" --licenses > LICENSES.txt
# The build adds versions to the reviewed notices. Compare them with the lockfile
# in the published crate, which Cargo resolves separately.
{
    (cd source && python3 "$licenses" --versions)
    printf '\nmusl (Linux only)\n\n'
    cat source/MUSL-COPYRIGHT
    printf '\n'
    cat source/LICENSE
} | diff -u - LICENSES.txt
if [[ $target == aarch64-apple-darwin ]]; then
    "${cli[@]}" pair --help > /dev/null
    "${cli[@]}" open --help > /dev/null
    "${cli[@]}" host run --help > host-help
    grep -q -- '--relay' host-help
elif "${cli[@]}" host --help > /dev/null 2>&1; then
    echo "The offline CLI unexpectedly includes the host" >&2
    exit 1
fi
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
    if [[ -n $creator ]]; then
        mv "$creator" "$dist/portchime-profile-creator"
    fi
    mv "$executable" LICENSES.txt "$dist/"
fi
