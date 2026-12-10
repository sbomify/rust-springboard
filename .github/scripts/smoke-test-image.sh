#!/usr/bin/env bash
# Smoke-test a rusty-springboard image: it runs as non-root, starts with a fresh volume, answers
# /healthz, /.well-known/tea and the home page, and reports healthy to Docker.
#
#   smoke-test-image.sh IMAGE
set -euo pipefail
image="$1"

user=$(docker image inspect --format '{{.Config.User}}' "$image")
if [[ "$user" != "65532:65532" ]]; then
  echo "the image runs as '$user', not 65532:65532" >&2
  exit 1
fi
docker run --rm --network none "$image" --version

name="smoke-$$"
cleanup() {
  docker logs "$name" 2>&1 | tail -n 50 || true
  docker rm -f "$name" > /dev/null 2>&1 || true
  docker volume rm "$name" > /dev/null 2>&1 || true
}
trap cleanup EXIT
# No network for upstream work: Maven lookups, keyserver and PostHog are off or unreachable.
docker volume create "$name" > /dev/null
docker run -d --name "$name" -p 127.0.0.1:18000:8000 -v "$name:/data" \
  -e SPRINGBOARD_MAVEN_REPOSITORY_URL= -e SPRINGBOARD_SIGNATURE_VERIFICATION=false \
  -e SPRINGBOARD_SERVER_ROOT_URL=http://127.0.0.1:18000 "$image"

for _ in $(seq 1 60); do
  if curl -fsS http://127.0.0.1:18000/healthz > /dev/null 2>&1; then
    break
  fi
  sleep 1
done
curl -fsS http://127.0.0.1:18000/healthz
curl -fsS http://127.0.0.1:18000/.well-known/tea | grep -q '"url":"http://127.0.0.1:18000"'
curl -fsS http://127.0.0.1:18000/ | grep -q "SBOMs for Spring Boot applications"
# The state went to the volume, owned by the image's user.
docker exec "$name" /usr/local/bin/rusty-springboard queue status
for _ in $(seq 1 60); do
  status=$(docker inspect --format '{{.State.Health.Status}}' "$name")
  [[ "$status" == "healthy" ]] && break
  sleep 2
done
if [[ "$status" != "healthy" ]]; then
  echo "the container reports $status" >&2
  exit 1
fi
echo "image $image passed the smoke test"
