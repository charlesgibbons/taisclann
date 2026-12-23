#!/bin/sh
# End-to-end test of discovery: a throwaway Taisclann and the lab, through
# every state, checking what Taisclann makes of each. Needs only Docker.
#
#   lab/e2e.sh             build the image from this folder, run, clean up
#   NO_BUILD=1 lab/e2e.sh  use the existing taisclann:local image as it is
#   KEEP=1 lab/e2e.sh      leave the test instance running to look at it
#
# It runs as its own Compose project, so your own Taisclann and its data are
# not touched. It does reuse the lab's files, leaving the lab in 'base'.
set -eu
cd "$(dirname "$0")/.."
export COMPOSE_PROJECT_NAME=taisclann-e2e
export LAB_EXTRA_COMPOSE=docker-compose.e2e.yml
export LAB_NETWORK=taisclann-e2e_default
export LAB_SECRETS_DIR=lab/run/e2e/secrets
WORK=lab/run/e2e
C="docker compose -f docker-compose.yml -f docker-compose.collector.yml -f docker-compose.lab.yml -f docker-compose.e2e.yml"

cleanup() {
  status=$?
  if [ $status -ne 0 ]; then
    echo "--- Taisclann's log" >&2
    $C logs --no-color --tail 60 taisclann >&2 2>&1 || true
  fi
  if [ "${KEEP:-}" = 1 ]; then
    echo "Left running (KEEP=1). Remove it with: COMPOSE_PROJECT_NAME=taisclann-e2e $C down -v"
  else
    $C down -v --remove-orphans >/dev/null 2>&1 || true
    rm -rf "$WORK"
  fi
  [ $status -eq 0 ] && echo "End-to-end test passed." || echo "End-to-end test FAILED." >&2
}
trap cleanup EXIT

rm -rf "$WORK" && mkdir -p "$WORK/secrets"
head -c 32 /dev/urandom | base64 | tr -d '=\n' | tr '+/' '-_' > "$WORK/db_key"

# Build by default, so the test never runs stale code (Docker's cache makes
# an unchanged rebuild quick).
if [ "${NO_BUILD:-}" != 1 ]; then
  echo "Building the image"
  $C build taisclann
fi
echo "Starting a throwaway Taisclann"
$C up -d taisclann
for i in $(seq 1 60); do
  $C exec -T taisclann taisclann healthcheck >/dev/null 2>&1 && break
  [ "$i" -lt 60 ] || { $C logs taisclann | tail -30; exit 1; }
  sleep 2
done
$C cp taisclann:/data/tls/self-signed.crt "$WORK/secrets/taisclann-ca.crt"

api() {
  docker run --rm --network "$LAB_NETWORK" -e PYTHONDONTWRITEBYTECODE=1 \
    -v "$PWD/lab:/lab:ro" -v "$PWD/$WORK:/work" python:3.13-slim python /lab/e2e.py "$@"
}
api setup

for state in base changed removed broken; do
  echo "== $state"
  lab/world.sh "$state" >/dev/null
  [ "$state" = base ] && lab/collect.sh -check
  lab/collect.sh -once
  api check "$state"
done
lab/world.sh base >/dev/null
