#!/usr/bin/env bash
# Usage: scripts/smoke.sh <image> <platform>
# Runs the image without any configuration (under QEMU for foreign platforms)
# and checks: non-root user, architecture, built-in defaults with the cache
# under /var/lib/sailfish (K11), /healthz, /readyz, /v2/ and the allow-list.
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "usage: $0 <image> <platform>" >&2
  exit 2
fi
image=$1
platform=$2
port=18080
base="http://127.0.0.1:$port"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# No --rm: a crashed container must stay around so its logs can be printed.
cid=$(docker run -d --platform "$platform" -p "127.0.0.1:$port:8080" "$image")
cleanup() {
  local status=$?
  if [[ $status -ne 0 ]]; then
    echo "--- container logs ---" >&2
    docker logs "$cid" >&2 || true
  fi
  docker rm -f "$cid" >/dev/null || true
  exit "$status"
}
trap cleanup EXIT

# QEMU startup can be slow.
for ((i = 0; i < 90; i++)); do
  if curl -fsS --max-time 2 "$base/healthz" >/dev/null 2>&1; then
    break
  fi
  if [[ $(docker inspect -f '{{.State.Running}}' "$cid") != true ]]; then
    fail "container exited before becoming healthy"
  fi
  sleep 1
done

body=$(curl -fsS --max-time 5 "$base/healthz") || fail "/healthz not reachable within 90 s"
[[ $body == ok ]] || fail "/healthz body: '$body', want 'ok'"

# The cache database under /var/lib/sailfish answers: the directory is writable by 65532.
body=$(curl -fsS --max-time 5 "$base/readyz") || fail "/readyz not ready"
[[ $body == ok ]] || fail "/readyz body: '$body', want 'ok'"

body=$(curl -fsS --max-time 5 "$base/v2/")
[[ $body == '{}' ]] || fail "/v2/ body: '$body', want '{}'"

code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$base/v2/a/manifests/latest?ns=evil.example")
[[ $code == 403 ]] || fail "registry outside the allow-list: HTTP $code, want 403"

logs=$(docker logs "$cid" 2>&1)
grep -qF 'Registries: 25 (built-in defaults)' <<<"$logs" || fail "startup line does not show the default registries"
grep -qF 'Cache:      local /var/lib/sailfish/blobs (sqlite /var/lib/sailfish/cache.db)' <<<"$logs" \
  || fail "startup line does not show the default cache"

user=$(docker image inspect -f '{{.Config.User}}' "$image")
case $user in
  65532:65532 | 65532 | nonroot | nonroot:nonroot) ;;
  *) fail "image user: '$user', want 65532" ;;
esac

IFS=/ read -r _ want_arch want_variant <<<"$platform"
read -r arch variant < <(docker image inspect -f '{{.Architecture}} {{.Variant}}' "$image")
[[ $arch == "$want_arch" ]] || fail "image arch: '$arch', want '$want_arch'"
if [[ -n ${want_variant:-} && ${variant:-} != "$want_variant" ]]; then
  fail "image variant: '${variant:-}', want '$want_variant'"
fi

echo "smoke ok: $image $platform (user $user)"
