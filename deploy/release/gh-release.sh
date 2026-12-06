#!/usr/bin/env bash
# GitHub release steps shared by .github/workflows/release.yml and deploy/release/macos.sh.
# Needs gh, signed in (GH_TOKEN in CI), and is run from a checkout of the release tag.
#
#   gh-release.sh check-tag <tag>          the tag is vX.Y.Z[-pre] and X.Y.Z is Cargo.toml's
#                                          version; prints prerelease=true|false
#   gh-release.sh draft <tag> <file>...    upload to the tag's one draft release, creating it
#                                          if there is none; retries each upload
#   gh-release.sh publish <tag>            check the draft holds exactly the expected archives
#                                          and that each is sound, add SHA256SUMS, publish.
#                                          macOS only (it checks the notarization). Prints
#                                          published=true, or published=false while the macOS
#                                          archive is still missing
#
# Outputs (prerelease=, published=) also go to $GITHUB_OUTPUT when it is set.
# There must never be two releases, draft or not, for one tag: `gh release` picks one of them
# silently, and v0.7.0 was published from the wrong draft that way. Both commands refuse.
set -euo pipefail

# Each archive deploy/release/package.sh makes: relay-pkcs11-<tag>-<target>.tar.gz.
TARGETS="aarch64-apple-darwin x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu x86_64-unknown-linux-musl aarch64-unknown-linux-musl"

die() { echo "error: $*" >&2; exit 1; }
out() { echo "$1"; [ -z "${GITHUB_OUTPUT:-}" ] || echo "$1" >>"$GITHUB_OUTPUT"; }
repo() { gh repo view --json nameWithOwner --jq .nameWithOwner; }

check_tag_format() {
  [[ $1 =~ ^v([0-9]+\.[0-9]+\.[0-9]+)(-[0-9A-Za-z.]+)?$ ]] || die "tag $1 is not vX.Y.Z or vX.Y.Z-pre"
}

prerelease_of() { [[ $1 == *-* ]] && echo true || echo false; }

# release_rows <tag>: "<id> <draft>" for every release, draft or published, with that tag.
release_rows() {
  gh api "repos/$REPO/releases?per_page=100" --paginate \
    --jq ".[] | select(.tag_name == \"$1\") | \"\(.id) \(.draft)\""
}

# draft_id <tag> [create]: the tag's single draft. Refuses a published release or several drafts.
draft_id() {
  local rows published drafts n
  rows=$(release_rows "$1")
  published=$(awk '$2 == "false" { print $1 }' <<<"$rows")
  drafts=$(awk '$2 == "true" { print $1 }' <<<"$rows")
  [ -z "$published" ] || { echo "published"; return; }
  n=$(grep -c . <<<"$drafts" || true)
  if [ "$n" -gt 1 ]; then
    die "$n draft releases for $1 ($(tr '\n' ' ' <<<"$drafts")). Keep one; delete the others with: gh api -X DELETE repos/$REPO/releases/<id>"
  fi
  if [ "$n" -eq 1 ]; then echo "$drafts"; return; fi
  [ "${2:-}" = create ] || die "no draft release for $1"
  gh api "repos/$REPO/git/ref/tags/$1" --silent 2>/dev/null || die "tag $1 is not on GitHub; push it first"
  gh api -X POST "repos/$REPO/releases" -f tag_name="$1" -f name="$1" -F draft=true \
    -F prerelease="$(prerelease_of "$1")" -F generate_release_notes=true --jq .id
}

upload() { # upload <tag> <file>: GitHub's upload endpoint times out now and then (HTTP 408)
  local i
  for i in 1 2 3 4 5; do
    gh release upload "$1" "$2" --clobber && return
    echo "upload of $(basename "$2") failed (attempt $i); retrying" >&2
    sleep $((i * 10))
  done
  die "could not upload $2"
}

# check_archive <file> <lib>: exactly lib/<lib> and LICENSE, nothing else.
check_archive() {
  local list
  list=$(tar -tzf "$1" | sed 's|/$||' | LC_ALL=C sort | tr '\n' ' ')
  [ "$list" = "LICENSE lib lib/$2 " ] || die "$(basename "$1") holds: $list"
}

cmd=${1:-}; tag=${2:-}
[ -n "$cmd" ] && [ -n "$tag" ] || die "usage: gh-release.sh check-tag|draft|publish <tag> [file...]"
check_tag_format "$tag"
shift 2

case "$cmd" in
  check-tag)
    want=$(sed -n '/^\[workspace.package\]/,/^\[/ s/^version = "\(.*\)"$/\1/p' Cargo.toml)
    [[ $tag =~ ^v([0-9.]+) ]]
    [ "${BASH_REMATCH[1]}" = "$want" ] || die "tag $tag doesn't match the workspace version $want in Cargo.toml"
    out "prerelease=$(prerelease_of "$tag")"
    ;;

  draft)
    [ $# -gt 0 ] || die "draft: no files"
    REPO=$(repo)
    id=$(draft_id "$tag" create)
    [ "$id" != published ] || die "$tag is already published; a published release is never changed"
    echo "draft release $id for $tag"
    for f in "$@"; do upload "$tag" "$f"; echo "uploaded $(basename "$f")"; done
    ;;

  publish)
    [ "$(uname)" = Darwin ] || die "publish checks the notarization, so it runs on macOS"
    REPO=$(repo)
    id=$(draft_id "$tag")
    if [ "$id" = published ]; then echo "$tag is already published"; out "published=true"; exit 0; fi
    assets=$(gh api "repos/$REPO/releases/$id" --jq '.assets[] | "\(.id) \(.state) \(.name)"')
    work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
    for t in $TARGETS; do
      name="relay-pkcs11-$tag-$t.tar.gz"
      row=$(awk -v n="$name" '$3 == n' <<<"$assets")
      if [ -z "$row" ]; then
        if [ "$t" = aarch64-apple-darwin ]; then
          echo "::warning::The macOS archive isn't on the draft yet. On the Mac: deploy/release/macos.sh $tag, then publish with: gh workflow run release.yml -f tag=$tag"
          out "published=false"; exit 0
        fi
        die "$name is missing from the draft"
      fi
      read -r aid state _ <<<"$row"
      [ "$state" = uploaded ] || die "$name is $state, not uploaded"
      gh api -H "Accept: application/octet-stream" "repos/$REPO/releases/assets/$aid" >"$work/$name"
      case "$t" in *-darwin) lib=librelay_pkcs11.dylib ;; *) lib=librelay_pkcs11.so ;; esac
      check_archive "$work/$name" "$lib"
    done
    { echo SHA256SUMS; for t in $TARGETS; do echo "relay-pkcs11-$tag-$t.tar.gz"; done; } >"$work/expected"
    extra=$(awk '{ print $3 }' <<<"$assets" | grep -vxFf "$work/expected" || true)
    [ -z "$extra" ] || die "unexpected files on the draft: $extra"

    # The macOS dylib: Developer ID, hardened runtime, and Apple's notarization ticket.
    mkdir "$work/mac"
    tar -xzf "$work/relay-pkcs11-$tag-aarch64-apple-darwin.tar.gz" -C "$work/mac"
    dylib="$work/mac/lib/librelay_pkcs11.dylib"
    sig=$(codesign -dvv "$dylib" 2>&1) || die "macOS dylib is not signed"
    grep -q '^Authority=Developer ID Application' <<<"$sig" || die "macOS dylib is not Developer ID signed"
    grep -q 'flags=.*runtime' <<<"$sig" || die "macOS dylib has no hardened runtime"
    notary=$(spctl -a -t open --context context:primary-signature -v "$dylib" 2>&1) || die "Gatekeeper rejects the macOS dylib: $notary"
    grep -q 'source=Notarized Developer ID' <<<"$notary" || die "macOS dylib is not notarized: $notary"

    (cd "$work" && shasum -a 256 relay-pkcs11-*.tar.gz >SHA256SUMS && cat SHA256SUMS)
    upload "$tag" "$work/SHA256SUMS"
    url=$(gh api -X PATCH "repos/$REPO/releases/$id" -F draft=false -F prerelease="$(prerelease_of "$tag")" --jq .html_url)
    echo "published $url"
    out "published=true"
    ;;

  *) die "unknown command $cmd" ;;
esac
