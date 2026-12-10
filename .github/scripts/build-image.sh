#!/usr/bin/env bash
# Reproducible builds of the Dockerfile with BuildKit: SOURCE_DATE_EPOCH is the commit time, and
# every timestamp in the result is rewritten to it, so the same commit gives the same digest.
#
#   build-image.sh image   VERSION OUTPUT [--no-cache]   # OUTPUT: a buildx --output value (no timestamps option)
#   build-image.sh binary  VERSION DEST_DIR              # the `binary` stage, for release tarballs
#
# Prints the image digest (image mode). The builder is BuildKit in a container, pinned by digest.
set -euo pipefail

BUILDKIT=moby/buildkit:v0.35.1@sha256:baf6138eb8c37644800c7c913fba051e840ebb9ba13eaf92d92ef9a1712d0b4c
mode="$1"
version="$2"
dest="$3"
shift 3

if ! docker buildx inspect springboard > /dev/null 2>&1; then
  docker buildx create --name springboard --driver docker-container --driver-opt "image=$BUILDKIT" > /dev/null
fi
epoch=$(git log -1 --pretty=%ct)
revision=$(git rev-parse HEAD)
common=(--builder springboard --provenance=false --sbom=false
  --build-arg "SOURCE_DATE_EPOCH=$epoch" --build-arg "VERSION=$version" --build-arg "REVISION=$revision")

case "$mode" in
  image)
    meta=$(mktemp)
    docker buildx build "${common[@]}" "$@" --metadata-file "$meta" \
      --output "$dest,rewrite-timestamp=true" . >&2
    jq -r '."containerimage.digest"' "$meta"
    ;;
  binary)
    docker buildx build "${common[@]}" "$@" --target binary --output "type=local,dest=$dest" . >&2
    ;;
  *)
    echo "unknown mode $mode" >&2
    exit 2
    ;;
esac
