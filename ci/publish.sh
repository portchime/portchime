#!/usr/bin/env bash
set -euo pipefail

cd "$1"
export GH_REPO="${GITHUB_REPOSITORY:?}"
export LC_ALL=C
base="repos/$GH_REPO"

# A retry can find a tag or draft left by an earlier attempt. Never replace
# downloads on a published release or attach them to a different commit.
if [[ $(gh api "$base/commits/${TAG:?}" --jq .sha) != "${RELEASE_SHA:?}" ]]; then
    echo "The release tag does not point to the verified release PR merge." >&2
    exit 1
fi
release_id=$(gh release view "$TAG" --json databaseId,isDraft --jq 'select(.isDraft) | .databaseId')
if [[ ! $release_id =~ ^[0-9]+$ ]]; then
    echo "Expected a draft GitHub release for $TAG." >&2
    exit 1
fi

assets=(portchime-linux-x86_64 portchime-macos-arm64 LICENSES.txt)
sha256sum "${assets[@]}" | diff -u SHA256SUMS -
assets+=(SHA256SUMS)
gh release upload "$TAG" --clobber "${assets[@]}"

# The release must contain exactly the files that were attested.
release="$base/releases/$release_id"
sha256sum "${assets[@]}" | sort > expected
gh api "$release/assets" --paginate \
    --jq '.[] | "\(.digest | ltrimstr("sha256:"))  \(.name)"' | sort > uploaded
diff -u expected uploaded
gh api "$release" --method PATCH -F draft=false --jq .html_url
