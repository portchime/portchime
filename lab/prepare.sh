#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")"

if [[ $(uname -sm) != "Darwin arm64" || ! -x /usr/bin/sandbox-exec ]]; then
    echo "The lab requires Apple silicon macOS with sandbox-exec." >&2
    exit 1
fi

uv_bin=$(command -v uv)
go_bin=$(command -v go)
python_bin=$("${LAB_PYTHON:-python3.13}" -I -S -c 'import sys; print(sys.executable)')

# Require a clean directory so an earlier binary or virtual environment
# cannot supply a different version or a local account configuration.
mkdir .scratch
cd .scratch
mkdir home t3 ntfy-src ntfy-server
root=$PWD

function run_clean() {
    env -i HOME="$root/home" TMPDIR="$root/home" PATH=/usr/bin:/bin:/usr/sbin:/sbin "$@"
}

run_clean "$uv_bin" --no-config venv --no-python-downloads --python "$python_bin" .venv
install=("$uv_bin" --no-config pip install --no-python-downloads --python .venv/bin/python --require-hashes)

# Pin the build backend as well. Only http-ece requires a source build.
run_clean "${install[@]}" --no-build -r - <<'PACKAGES'
setuptools==80.9.0 --hash=sha256:062d34222ad13e0cc312a4c02d73f059e86a4acbfbdea8f8f76b28c99f306922
websockets==15.0.1 --hash=sha256:746ee8dba912cd6fc889a8147168991d50ed70447bf18bcda7039f7d2e3d9151
httptools==0.7.1 --hash=sha256:601b7628de7504077dd3dcb3791c6b8694bbd967148a6d1f01806509254fb1ca
cryptography==51.0.1 --hash=sha256:bd30acaa76c9f3a0037cb2a9250558bf207b98b9fc97dc1322654986f8a789c2
bcrypt==5.0.0 --hash=sha256:0c418ca99fd47e9c59a301744d63328f17798b5947b0f791e9af3c1c499c2d0a
cffi==2.1.1 --hash=sha256:19ee6127ee34de7d83ce3d371ebc5ed91addbdcc39f9ab15ce4eb35a4e534971
pycparser==3.12 --hash=sha256:a076f3f489b39b43ed13563a1dafe42447445bec2e294154ec5c57fcdda4c85e
PACKAGES
run_clean "${install[@]}" --no-build-isolation --no-deps -r - <<'PACKAGES'
http-ece==1.2.1 --hash=sha256:8c6ab23116bbf6affda894acfd5f2ca0fb8facbcbb72121c11c75c33e7ce8cff
PACKAGES
run_clean "$uv_bin" --no-config pip check --python .venv/bin/python

function fetch_archive() {
    run_clean curl -qfsSL --proto '=https' --retry 2 "$1" -o "$2.tar.gz"
    echo "$3  $2.tar.gz" | run_clean shasum -a 256 -c -
    run_clean tar -xzf "$2.tar.gz" -C "$2" --strip-components=1
}

fetch_archive https://github.com/pingdotgg/t3code/releases/download/v0.1.16/t3-0.1.16-darwin-arm64.tar.gz \
    t3 a9cb55a39c98e7d135e966edccc222a08c7ddba23c950e6730a3e045efd714b1
fetch_archive https://codeload.github.com/binwiederhier/ntfy/tar.gz/refs/tags/v2.38.4 \
    ntfy-src c88ac398d05fcd89b25f20a139935b57d4256ff3d284eb3e9661145b942dba96

cd ntfy-src
# The macOS release omits the server. Go embeds these paths even when
# the web application is disabled and only the HTTP API is exercised.
mkdir -p server/site server/docs
touch server/site/app.html server/site/index.html server/docs/index.html
run_clean GOTOOLCHAIN=local GOWORK=off GOENV=off GOPROXY=https://proxy.golang.org \
    "$go_bin" build -modcacherw -mod=readonly -tags 'nofirebase nopayments' \
    -ldflags '-X main.version=2.38.4' -o ../ntfy-server/ntfy .
touch "$root/ready"
