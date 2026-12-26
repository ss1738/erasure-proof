#!/usr/bin/env bash
# Check a built image: ./deploy/smoke-test.sh erasure-proof:0.4.0
# Runs it locked down, erases a record with two operators, and stops it.
set -euo pipefail

image="${1:?usage: smoke-test.sh IMAGE}"
name="erasure-proof-smoke-$$"
trap 'docker rm -f -v "$name" >/dev/null 2>&1 || true' EXIT

fail() {
  echo "FAIL: $1" >&2
  docker logs "$name" >&2 || true
  exit 1
}

docker run -d --name "$name" --read-only --cap-drop ALL \
  --security-opt no-new-privileges -v /data -p 127.0.0.1::8080 \
  -e ERASURE_KEK=smoke-test-passphrase \
  -e "ERASURE_APPROVER_TOKENS=svc=app:t-app,ann=requester:t-req,bob=approver:t-app2" \
  "$image" >/dev/null
url="http://$(docker port "$name" 8080/tcp | head -n1)"

for _ in $(seq 1 50); do
  curl -sf "$url/health" >/dev/null && break
  sleep 0.2
done
curl -sf "$url/health" >/dev/null || fail "server did not start"

# expect STATUS TOKEN METHOD PATH [BODY]
expect() {
  local got
  got=$(curl -s -o /dev/null -w '%{http_code}' -X "$3" -H "Authorization: Bearer $2" \
    -H 'Content-Type: application/json' ${5:+-d "$5"} "$url$4")
  [ "$got" = "$1" ] || fail "$3 $4 returned $got, expected $1"
}

expect 200 t-app POST /vaults/seal \
  '{"id":"r1","subject":"s","ttl_secs":3600,"data":"x","require_dual_control":true}'
expect 200 t-app GET /vaults/r1/decrypt
expect 200 t-req POST /vaults/r1/request-shred '{}'
expect 403 t-req POST /vaults/r1/approve-shred '{}'
expect 200 t-app2 POST /vaults/r1/approve-shred '{}'
expect 410 t-app GET /vaults/r1/decrypt

[ "$(docker inspect -f '{{.Config.User}}' "$name")" = "10001:10001" ] || fail "image runs as root"

docker stop -t 10 "$name" >/dev/null
code=$(docker inspect -f '{{.State.ExitCode}}' "$name")
[ "$code" = 0 ] || fail "exit code $code after docker stop"
echo "PASS: $image"
