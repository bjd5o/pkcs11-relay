#!/usr/bin/env bash
# Which slow macOS CI jobs a change needs (.github/workflows/ci.yml, job `changes`).
#   .github/ci-changes.sh [<base> <head>]   prints apple=, provider-macos=, flake-macos= (true or
#                                          false), also to $GITHUB_OUTPUT when it is set
# Each job lists the paths it ignores; it is skipped only when every changed file is on its list.
# Anything else, including paths that don't exist yet, runs it, so a new directory can't leave a
# job silently stale. No base (a manual run, a new branch) runs everything.
set -euo pipefail

# Patterns are bash [[ == ]] globs: `*` also matches `/`, so `docs/*` covers subdirectories.
APPLE_IGNORE=(
  'docs/*' '*.md' 'deploy/*' 'fuzz/*' 'prototypes/*' '.flox/*' flake.nix flake.lock LICENSE
  tests/m3-gate.sh tests/macos-gate.sh .github/workflows/release.yml
)
PROVIDER_MACOS_IGNORE=(
  'docs/*' '*.md' 'apps/*' 'prototypes/*' 'fuzz/*' flake.nix flake.lock 'tests/sim-*.sh'
  .github/workflows/release.yml
)
FLAKE_MACOS_IGNORE=(
  'docs/*' '*.md' 'apps/*' 'tests/*' 'deploy/*' 'fuzz/*' 'prototypes/*' '.flox/*'
  .github/workflows/release.yml
)

out() { echo "$1"; [ -z "${GITHUB_OUTPUT:-}" ] || echo "$1" >>"$GITHUB_OUTPUT"; }

base=${1:-}; head=${2:-}
if [ -z "$base" ] || [ -z "$head" ] || [[ $base =~ ^0+$ ]]; then
  echo "no base to compare with: running every job"
  for j in apple provider-macos flake-macos; do out "$j=true"; done
  exit 0
fi

# --no-renames: a file moved out of crates/ shows its old path too, not only the new one.
changed=$(git diff --name-only --no-renames "$base...$head")
echo "changed files:"; sed 's/^/  /' <<<"$changed"

# needed <ignore patterns...>: true if some changed file matches none of them.
needed() {
  local f p
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    for p in "$@"; do
      # shellcheck disable=SC2053 # $p is a glob on purpose
      [[ $f == $p ]] && continue 2
    done
    echo true; return
  done <<<"$changed"
  echo false
}

out "apple=$(needed "${APPLE_IGNORE[@]}")"
out "provider-macos=$(needed "${PROVIDER_MACOS_IGNORE[@]}")"
out "flake-macos=$(needed "${FLAKE_MACOS_IGNORE[@]}")"
