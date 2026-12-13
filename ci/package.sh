#!/usr/bin/env bash
set -euo pipefail

work=$(mktemp -d /tmp/portchime-package.XXXXXXXX)
trap 'rm -rf "$work"' EXIT
export CARGO_NET_OFFLINE=true

package=(cargo package --locked -p portchime --target-dir "$work/target")
if [[ -z ${CI:-} ]]; then
    package+=(--allow-dirty)
fi
"${package[@]}"

# Install only what Cargo would publish, without access to the workspace manifest.
cp rust-toolchain.toml "$work/"
cd "$work"
mkdir source
tar -xzf target/package/portchime-*.crate -C source --strip-components=1
test -f source/Cargo.lock
cargo install --locked --path source --root "$work/install" --target-dir "$work/build"
cli="$work/install/bin/portchime"

"$cli" init
test -f portchime.yaml
"$cli" config check
cat > edited.yaml <<'YAML'
services:
  web: "[::1]:8080"
  code: "127.0.0.1:3773"
YAML
cp edited.yaml portchime.yaml
if "$cli" init 2>error; then
    echo "init accepted an existing configuration" >&2
    exit 1
fi
cmp edited.yaml portchime.yaml

"$cli" config check 2>&1 | diff -u - <(echo 'Valid configuration (2 services)')
"$cli" config show 2>&1 | diff -u - <(printf '%s\n' 'code -> [redacted]' 'web -> [redacted]')

echo '  bad: "private-value"' >> portchime.yaml
for action in check show; do
    if "$cli" config "$action" >output 2>error; then
        echo "config $action accepted an invalid service" >&2
        exit 1
    fi
    if [[ -s output ]] || ! grep -Fq 'portchime.yaml' error || grep -Eq 'private-value|127\.0\.0\.1|::1' error; then
        echo "config $action must report only a redacted error" >&2
        exit 1
    fi
done
