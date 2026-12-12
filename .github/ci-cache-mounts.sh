#!/usr/bin/env bash
# Keeps the Docker builds' cache mounts (RUN --mount=type=cache in deploy/Dockerfile.*) between CI
# runs (.github/workflows/ci.yml, job `integration`). BuildKit keeps them only on the machine that
# ran the build, and every runner starts empty, so cargo rebuilt every dependency every time.
#   .github/ci-cache-mounts.sh inject DIR    before the build: DIR/<id>/ into cache mount <id>
#   .github/ci-cache-mounts.sh extract DIR   after it: cache mount <id> into DIR/<id>/
#   INJECT_IDS="cargo-registry" ...  inject only these ids (default: all of them)
# DIR is what actions/cache restores and saves. Each step is a throwaway `docker buildx build` on
# the current builder, the one `docker compose up --build` uses, so they share the mounts.
set -euo pipefail

# The cache mount ids in deploy/Dockerfile.relay and deploy/Dockerfile.test.
IDS="cargo-registry relay-musl-target relay-gnu-target"
IMAGE=busybox:1.37@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec

cmd=${1:-} dir=${2:-}
[ -n "$cmd" ] && [ -n "$dir" ] || { echo "usage: $0 inject|extract DIR" >&2; exit 2; }
mounts=""
for id in $IDS; do mounts="$mounts --mount=type=cache,id=$id,target=/mnt/$id"; done
# Never `--no-cache`: it also rebuilds the base each cache mount sits on, which gives the build
# fresh, empty mounts. A value unique to this run makes the RUN step run anyway.
run_id="$(date +%s)-$$"

case $cmd in
  inject)
    mkdir -p "$dir"
    inject_ids=${INJECT_IDS:-$IDS}
    # The cache directory is the build context; an id with no directory stays empty.
    docker buildx build --progress=plain -f - "$dir" <<EOF
FROM $IMAGE
RUN$mounts --mount=type=bind,source=.,target=/in \\
    echo "inject $run_id" && for id in $IDS; do \\
      case " $inject_ids " in *" \$id "*) ;; *) continue ;; esac; \\
      if [ -d "/in/\$id" ]; then cp -a "/in/\$id/." "/mnt/\$id/"; echo "injected \$id"; fi; \\
    done
EOF
    # BuildKit keeps a copy of that context too. Drop it: past the builder's storage limit, its
    # garbage collector would start evicting cache records, the mounts included.
    docker buildx prune -f --filter type=source.local >/dev/null
    ;;
  extract)
    rm -rf "$dir"
    mkdir -p "$dir"
    # The export below once hung with no output for hours (main, 2026-12-12); this shows whether
    # the runner was short of disk.
    df -h / "$dir"
    docker system df
    docker buildx build --progress=plain --output "type=local,dest=$dir" -f - "$dir" <<EOF
FROM $IMAGE AS copy
RUN$mounts echo "extract $run_id" && mkdir /out && for id in $IDS; do cp -a "/mnt/\$id" "/out/\$id"; done
FROM scratch
COPY --from=copy /out /
EOF
    du -sh "$dir"/* 2>/dev/null || true
    df -h /
    ;;
  *)
    echo "usage: $0 inject|extract DIR" >&2
    exit 2
    ;;
esac
