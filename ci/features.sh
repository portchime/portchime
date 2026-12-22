#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

# Review changes to the actual provider features even if the direct pins stay
# the same. A second dependency can enable features on a shared crate.
transport_features() {
    awk '$1 ~ /^(iroh|iroh-relay|noq|rustls)$/ {print $1, $3}' | sort -u
}

for target in x86_64-unknown-linux-gnu x86_64-unknown-linux-musl aarch64-unknown-linux-gnu aarch64-apple-darwin; do
    tree=(cargo tree --locked --target "$target" --prefix none)
    # core_detect is an x86 dependency of the offline parser.
    expected=$(awk -v target="$target" '$1 != "core_detect" || target ~ /^x86_64-/' ci/offline-dependencies.txt)
    offline=$("${tree[@]}" -p portchime --edges normal,build | awk 'NF {print $1}' | sort -u)
    diff -u <(echo "$expected") <(echo "$offline")

    # Default tests can use tempfile but must not build the transport or server.
    tests=$("${tree[@]}" --workspace | transport_features)
    if [[ -n $tests ]]; then
        echo "Default tests include transport crates on $target" >&2
        exit 1
    fi

    production=$("${tree[@]}" -p portchime --features network --edges normal,build --format '{p} {f}' | transport_features)
    diff -u - <(echo "$production") <<'FEATURES'
iroh tls-aws-lc-rs
iroh-relay tls-aws-lc-rs
noq aws-lc-rs,runtime-tokio,rustls
rustls aws-lc-rs,aws_lc_rs,log,logging,prefer-post-quantum,std,tls12
FEATURES
    network_tests=$("${tree[@]}" --workspace --features network --format '{p} {f}' | transport_features)
    diff -u <(echo "$production") <(echo "$network_tests")

    combined=$("${tree[@]}" --workspace --features host,network --format '{p} {f}' | transport_features)
    diff -u <(echo "$production") <(echo "$combined")

    # Workspace tests can unify features that the standalone download lacks.
    if [[ $target == aarch64-apple-darwin ]]; then
        release=$("${tree[@]}" -p portchime --features desktop --edges normal,build --format '{p} {f}' | transport_features)
        diff -u <(echo "$production") <(echo "$release")
    fi

    desktop=$("${tree[@]}" --workspace --features desktop --format '{p} {f}' | transport_features)
    diff -u <(echo "$production") <(echo "$desktop")

    # RUSTSEC-2026-0543 applies to the Windows side of netwatch. Fail if that
    # dependency becomes active on a supported build or test target.
    graph=$("${tree[@]}" --workspace --all-features)
    if grep '^chrono ' <<<"$graph"; then
        echo "chrono is active on $target" >&2
        exit 1
    fi
done
