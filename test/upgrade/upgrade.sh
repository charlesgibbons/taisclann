#!/usr/bin/env bash
# Upgrade, restart, wrong key, backup and restore, with real images on a real
# volume (test/run.sh upgrade, or make test-upgrade).
#
# 1. The previous release (ghcr.io/charlesgibbons/taisclann:$UPGRADE_FROM)
#    starts on a fresh volume and gets data (harness/test_upgrade.py seed).
# 2. The new image starts on that volume: everything is still there      T03
# 3. It restarts: still there                                           T07
# 4. It starts with the wrong database key: it refuses, and says so
#    without printing either key                                        T05
# 5. The volume is copied (as make backup does), restored to a new volume
#    and started: still there                                           T06
#
# Every key and password here is a public test value for throwaway volumes.
set -uo pipefail
cd "$(dirname "$0")/.."
TEST_DIR=$(pwd)
RESULTS=${RESULTS:-$TEST_DIR/results}
NEW=${TAISCLANN_IMAGE:-taisclann:local}
FROM=${UPGRADE_FROM:-0.2.0}
OLD=${UPGRADE_OLD_IMAGE:-ghcr.io/charlesgibbons/taisclann:$FROM}
RUNNER_IMAGE=${RUNNER_IMAGE:-taisclann-test-runner}
KEY=upgrade-test-key-0123456789abcdefghijklmnopqrst
WRONG=upgrade-wrong-key-zyxwvutsrqponmlkjihgfedcba98
NAME=taisclann-upgrade-test
VOL=taisclann-upgrade-a
VOL2=taisclann-upgrade-b
STATE=/test/results/upgrade/state.json
status=0
mkdir -p "$RESULTS/upgrade"

cleanup() {
  docker rm -f "$NAME" >/dev/null 2>&1
  docker volume rm -f "$VOL" "$VOL2" >/dev/null 2>&1
}
trap cleanup EXIT
cleanup

record() {   # record IDS passed|failed DETAIL
  local d=${3//\"/\\\"} rows="" id
  for id in ${1//,/ }; do
    rows+="${rows:+,}\"$id\":{\"status\":\"$2\",\"passed\":$([ "$2" = passed ] && echo 1 || echo 0),\"failed\":$([ "$2" = failed ] && echo 1 || echo 0),\"skipped\":0,\"tests\":[{\"test\":\"upgrade.sh $id\",\"outcome\":\"$2\",\"detail\":\"$d\"}]}"
  done
  printf '{"plan":{%s}}\n' "$rows" > "$RESULTS/upgrade/plan-script-${1//,/-}.json"
  [ "$2" = failed ] && status=1
  return 0
}

start() {   # start IMAGE VOLUME KEY
  docker rm -f "$NAME" >/dev/null 2>&1
  docker run -d --name "$NAME" -v "$2:/data" -e TAISCLANN_DB_KEY="$3" -e TAISCLANN_SETUP_TOKEN=harness-setup-token \
    -e TAISCLANN_PUBLIC_URL=https://localhost:8443 "$1" >/dev/null || return 1
}

healthy() {   # wait for /api/health; fail if the container stops
  local i
  for i in $(seq 1 60); do
    [ "$(docker inspect -f '{{.State.Running}}' "$NAME" 2>/dev/null)" = true ] || return 1
    docker exec "$NAME" taisclann healthcheck >/dev/null 2>&1 && return 0
    sleep 2
  done
  return 1
}

check() {   # check STAGE PLAN-IDS
  docker run --rm --network "container:$NAME" -v "$TEST_DIR:/test" -w /test/harness \
    -e UPGRADE_STAGE="$1" -e UPGRADE_PLAN="$2" -e UPGRADE_STATE=$STATE -e TAISCLANN_URL=https://localhost:8443 -e REQUIRE_ALL=1 \
    "$RUNNER_IMAGE" pytest -q test_upgrade.py --results-dir="/test/results/upgrade/$1-${2//,/-}" -p no:cacheprovider
}

echo "Previous release: $OLD"
if ! docker pull "$OLD" >/dev/null 2>&1 && ! docker image inspect "$OLD" >/dev/null 2>&1; then
  record T03,T05,T06,T07 failed "could not pull $OLD (set UPGRADE_FROM, or docker login ghcr.io for a private package)"
  exit 1
fi

docker volume create "$VOL" >/dev/null
start "$OLD" "$VOL" "$KEY" && healthy || { docker logs "$NAME" | tail -30; record T03 failed "the previous release did not start"; exit 1; }
check seed T03 || { record T03 failed "could not add data to the previous release"; exit 1; }
docker stop "$NAME" >/dev/null

echo "Upgrade to $NEW"
start "$NEW" "$VOL" "$KEY" && healthy || { docker logs "$NAME" | tail -30; record T03 failed "the new image did not start on the old data"; exit 1; }
check check T03 || status=1

echo "Restart"
docker restart "$NAME" >/dev/null && healthy || record T07 failed "did not come back after a restart"
check check T07 || status=1

echo "Wrong database key"
docker stop "$NAME" >/dev/null
start "$NEW" "$VOL" "$WRONG"
if healthy; then
  record T05 failed "started with the wrong database key"
else
  logs=$(docker logs "$NAME" 2>&1)
  printf '%s\n' "$logs" > "$RESULTS/upgrade/wrong-key.log"
  if printf '%s' "$logs" | grep -qF -e "$KEY" -e "$WRONG"; then
    record T05 failed "refused the wrong key, but printed a key in its log"
  else
    record T05 passed "refused to start with the wrong key, without printing a key (results/upgrade/wrong-key.log)"
  fi
fi
docker rm -f "$NAME" >/dev/null

echo "Backup and restore"
docker volume create "$VOL2" >/dev/null
if docker run --rm --user 0:0 -v "$VOL:/data:ro" -v "$VOL2:/restore" --entrypoint sh "$NEW" \
     -c 'cp -a /data/. /restore/' 2>"$RESULTS/upgrade/restore.log"; then
  start "$NEW" "$VOL2" "$KEY" && healthy && check check T06 || { status=1; docker logs "$NAME" | tail -30; }
else
  record T06 failed "could not copy the volume: see results/upgrade/restore.log"
fi
exit $status
