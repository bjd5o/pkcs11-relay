#!/usr/bin/env bash
# The macOS half of a release, on Brian's Mac, for when the release workflow has no signing
# secrets (docs/provider-macos.md, "Releasing"):
#   CODESIGN_IDENTITY="Developer ID Application: …" deploy/release/macos.sh v0.7.1
# Builds the dylib from a clean checkout of the tag (no local edits, no old builds), signs and
# notarizes it (the Relay Notary keychain profile), packages it, and uploads it to the tag's
# draft release. Then publish from the workflow, which checks every archive first:
#   gh workflow run release.yml -f tag=v0.7.1
# Needs gh signed in, the tag pushed, and the Developer ID certificate in the keychain.
set -euo pipefail
tag="${1:?usage: CODESIGN_IDENTITY=… deploy/release/macos.sh <tag>}"
: "${CODESIGN_IDENTITY:?set CODESIGN_IDENTITY to the Developer ID Application identity}"
root="$(cd "$(dirname "$0")/../.." && pwd)"
git -C "$root" fetch --quiet origin "refs/tags/$tag:refs/tags/$tag"
wt=$(mktemp -d "${TMPDIR:-/tmp}/relay-release.XXXXXX")
trap 'git -C "$root" worktree remove --force "$wt" 2>/dev/null || true' EXIT
git -C "$root" worktree add --quiet --detach "$wt" "refs/tags/$tag"
cd "$wt"
deploy/release/gh-release.sh check-tag "$tag" >/dev/null
# The Rust version CI uses: RUSTUP_TOOLCHAIN in the project Flox environment.
RUSTUP_TOOLCHAIN=$(sed -n 's/^RUSTUP_TOOLCHAIN = "\([^"]*\)"$/\1/p' .flox/env/manifest.toml)
export RUSTUP_TOOLCHAIN
deploy/macos/build-provider.sh
deploy/macos/notarize.sh dist/librelay_pkcs11-aarch64-apple-darwin.dylib
mkdir dist/in
cp dist/librelay_pkcs11-aarch64-apple-darwin.dylib dist/in/
# Only the macOS archive is built here, so drop package.sh's warnings about the Linux ones.
deploy/release/package.sh "$tag" dist/in 2> >(grep -v '^warning: .* not found' >&2)
deploy/release/gh-release.sh draft "$tag" "dist/release/$tag/relay-pkcs11-$tag-aarch64-apple-darwin.tar.gz"
echo "uploaded. Publish with: gh workflow run release.yml -f tag=$tag"
