#!/usr/bin/env bash
# Taisclann as a service, end to end on one Docker host: the control plane
# (Docker driver, file key provider) creates two customers' instances from
# the image just built, checks each answers only as itself, then deletes one
# and checks its key, volume and network are gone while the other carries on.
#
#   docker build -t taisclann:local . && docker build --target control -t taisclann:control .
#   test/saas/smoke.sh
set -euo pipefail
cd "$(dirname "$0")"
work=$(mktemp -d)
cleanup() {
  [ -n "${cp:-}" ] && kill "$cp" 2>/dev/null || true
  for t in acme pets; do
    docker rm -f "taisclann-$t" >/dev/null 2>&1 || true
    docker volume rm -f "taisclann-$t-data" >/dev/null 2>&1 || true
    docker network rm "taisclann-$t" >/dev/null 2>&1 || true
  done
  rm -rf "$work"
}
trap cleanup EXIT

docker rm -f taisclann-control-copy >/dev/null 2>&1 || true
docker create --name taisclann-control-copy taisclann:control >/dev/null
docker cp taisclann-control-copy:/usr/local/bin/taisclann-control "$work/taisclann-control"
docker rm taisclann-control-copy >/dev/null

export TAISCLANN_KEY_PROVIDER=file TAISCLANN_KEY_DIR="$work/keys" \
  TAISCLANN_CONTROL_DATA_DIR="$work/control" TAISCLANN_CONTROL_STORE=memory \
  TAISCLANN_CONTROL_DRIVER=docker TAISCLANN_CONTROL_IMAGE=taisclann TAISCLANN_CONTROL_VERSION=local \
  TAISCLANN_CONTROL_TOKEN=tco_smoke-test-token TAISCLANN_CONTROL_BASE_DOMAIN=localhost \
  TAISCLANN_CONTROL_HEALTH_EVERY=5s TAISCLANN_CONTROL_ADDR=127.0.0.1:19443 TAISCLANN_CONTROL_BASE_PORT=18601 \
  TAISCLANN_CONTROL_URL=https://127.0.0.1:19443
"$work/taisclann-control" serve > "$work/control.log" 2>&1 &
cp=$!
for _ in $(seq 60); do curl -skf https://127.0.0.1:19443/healthz >/dev/null && break; sleep 1; done

fail() { echo "FAIL: $*"; cat "$work/control.log" | tail -40; exit 1; }
api() { curl -sk -H "Authorization: Bearer $TAISCLANN_CONTROL_TOKEN" "$@"; }

"$work/taisclann-control" create acme "Acme Health NHS Trust" || fail "create acme"
"$work/taisclann-control" create pets "Example Pet Shops" || fail "create pets"

healthy() { api -X POST https://127.0.0.1:19443/api/health | python3 -c "import json,sys; t={x['id']:x for x in json.load(sys.stdin)}; print(t.get('$1',{}).get('healthy'))"; }
for t in acme pets; do
  for _ in $(seq 60); do [ "$(healthy $t)" = True ] && break; sleep 2; done
  [ "$(healthy $t)" = True ] || { docker logs "taisclann-$t" | tail -20; fail "$t never became healthy"; }
done
"$work/taisclann-control" tenants

curl -sk https://127.0.0.1:18601/api/health | grep -q '"tenant":"acme"' || fail "acme's port does not answer as acme"
curl -sk https://127.0.0.1:18602/api/health | grep -q '"tenant":"pets"' || fail "pets' port does not answer as pets"
code=$(curl -sk -o /dev/null -w '%{http_code}' -H 'Taisclann-Tenant: pets' https://127.0.0.1:18601/api/health)
[ "$code" = 421 ] || fail "a request for pets at acme's instance got $code, not 421"

# Each instance is alone on its own network, and runs read-only without root.
[ "$(docker network inspect taisclann-acme -f '{{len .Containers}}')" = 1 ] || fail "acme's network is shared"
[ "$(docker inspect taisclann-acme -f '{{.HostConfig.ReadonlyRootfs}} {{.Config.User}}')" = "true 65532:65532" ] || fail "acme's container is not locked down"
# The wrapped key and set-up token are files, not in the container's settings.
docker inspect taisclann-acme -f '{{json .Config.Env}}' | grep -q 'DB_KEY_WRAPPED=' && fail "the wrapped key is in the container's environment"
# Each container can see only its own key-encryption key.
docker inspect taisclann-acme -f '{{json .Mounts}}' | grep -q 'taisclann-pets.kek' && fail "acme can see pets' key"

"$work/taisclann-control" delete acme --confirm acme || fail "delete acme"
[ ! -e "$work/keys/taisclann-acme.kek" ] || fail "acme's key-encryption key is still there"
docker volume inspect taisclann-acme-data >/dev/null 2>&1 && fail "acme's volume is still there"
docker inspect taisclann-acme >/dev/null 2>&1 && fail "acme's container is still there"
[ "$(healthy pets)" = True ] || fail "pets went down when acme was deleted"
"$work/taisclann-control" tenants
echo "SaaS smoke test passed"
