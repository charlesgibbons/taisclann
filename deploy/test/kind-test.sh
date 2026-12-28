#!/usr/bin/env bash
# Deploys the Helm chart to a kind cluster and checks it end to end: set-up
# needs the token, a collector joins from a secret, data and keys survive pod
# restarts and upgrades. Run by CI; needs kind, kubectl, helm, curl and jq,
# and an image already loaded into kind (IMAGE).
set -euo pipefail
IMAGE=${IMAGE:-taisclann:local}
NS=taisclann
BASE=https://127.0.0.1:18443
cd "$(dirname "$0")/../.."
PF=""

fail() { echo "FAILED: $*" >&2; kubectl get pods -n "$NS" -o wide >&2 || true; kubectl logs -n "$NS" statefulset/taisclann --tail=60 >&2 || true; exit 1; }
# A deleted pod's replacement takes a moment to exist; kubectl wait fails
# at once on a pod that does not exist yet.
recreated() { for _ in $(seq 60); do kubectl get pod -n "$NS" "$1" >/dev/null 2>&1 && return; sleep 2; done; }
forward() {
  [ -n "$PF" ] && kill "$PF" 2>/dev/null || true
  kubectl port-forward -n "$NS" svc/taisclann 18443:8443 >/tmp/port-forward.log 2>&1 &
  PF=$!
  for _ in $(seq 1 30); do curl -fsk "$BASE/api/health" >/dev/null 2>&1 && return; sleep 1; done
  fail "no answer through the port-forward"
}
trap '[ -n "$PF" ] && kill "$PF" 2>/dev/null || true' EXIT
ok() { echo "  ok   $*"; }

values=(--set publicUrl=https://taisclann.test --set "image.repository=${IMAGE%:*}" --set "image.tag=${IMAGE##*:}"
  --set image.pullPolicy=Never --set ingress.enabled=false --set networkPolicy.enabled=false)

echo "== install"
helm install taisclann deploy/helm/taisclann -n "$NS" --create-namespace "${values[@]}" --wait --timeout 5m || fail "install"
key1=$(kubectl get secret -n "$NS" taisclann-db-key -o jsonpath='{.data.db-key}')
token=$(kubectl get secret -n "$NS" taisclann-setup-token -o jsonpath='{.data.setup-token}' | base64 -d)
[ -n "$key1" ] && [ -n "$token" ] || fail "secrets not made"
ok "installed; database key and set-up token made"
uid=$(kubectl exec -n "$NS" taisclann-0 -- id -u)
[ "$uid" = 65532 ] || fail "runs as $uid"
if kubectl exec -n "$NS" taisclann-0 -- touch /opt/x 2>/dev/null; then fail "root file system is writable"; fi
ok "runs as 65532 with a read-only root file system"

forward
body='{"organisationName":"Kind test","email":"admin@example.org","displayName":"Admin","password":"kind test password 1"}'
code=$(curl -sk -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d "$body" "$BASE/api/setup")
[ "$code" = 403 ] || fail "set-up without the token answered $code"
ok "set-up refused without the token"
body=$(echo "$body" | jq --arg t "$token" '. + {setupToken: $t}')
curl -fsk -c /tmp/jar -b /tmp/jar -H 'Content-Type: application/json' -d "$body" "$BASE/api/setup" >/dev/null || fail "set-up with the token"
csrf=$(curl -fsk -b /tmp/jar "$BASE/api/auth/me" | jq -r .csrfToken)
ok "set up with the token"

echo "== collector"
join=$(curl -fsk -b /tmp/jar -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -d '{"name":"kind","zone":"Cluster"}' "$BASE/api/collectors" | jq -r .joinCode)
[[ "$join" == tcj_*.*.* ]] || fail "join code has no certificate pin: $join"
kubectl create secret generic taisclann-join -n "$NS" --from-literal=join-code="$join"
helm upgrade taisclann deploy/helm/taisclann -n "$NS" "${values[@]}" --set collector.enabled=true --set collector.joinCodeSecret=taisclann-join --wait --timeout 5m || fail "upgrade with a collector"
for _ in $(seq 1 60); do
  st=$(curl -fsk -b /tmp/jar "$BASE/api/collectors" | jq -r '.items[] | select(.name=="kind") | .status')
  [ "$st" = online ] && break
  sleep 2
done
[ "$st" = online ] || fail "collector is $st"
ok "collector joined from the secret and is online"
kubectl delete pod -n "$NS" taisclann-collector-0 --wait
recreated taisclann-collector-0
kubectl wait -n "$NS" --for=condition=Ready pod/taisclann-collector-0 --timeout=3m || fail "collector after a restart"
ok "collector restarts without joining again"

echo "== persistence"
kubectl delete pod -n "$NS" taisclann-0 --wait
recreated taisclann-0
kubectl wait -n "$NS" --for=condition=Ready pod/taisclann-0 --timeout=3m || fail "pod after a restart"
forward
needs=$(curl -fsk "$BASE/api/auth/config" | jq -r .needsSetup)
[ "$needs" = false ] || fail "data lost on restart"
curl -fsk -b /tmp/jar "$BASE/api/auth/me" >/dev/null || fail "the session did not survive the restart"
curl -fsk -c /tmp/jar2 -H 'Content-Type: application/json' -d '{"email":"admin@example.org","password":"kind test password 1"}' "$BASE/api/auth/login" >/dev/null || fail "sign-in after a restart"
ok "data, sessions and accounts survive a pod restart"
helm upgrade taisclann deploy/helm/taisclann -n "$NS" "${values[@]}" --set collector.enabled=true --set collector.joinCodeSecret=taisclann-join --wait --timeout 5m || fail "second upgrade"
key2=$(kubectl get secret -n "$NS" taisclann-db-key -o jsonpath='{.data.db-key}')
[ "$key1" = "$key2" ] || fail "the database key changed on upgrade"
ok "the database key is kept on upgrade"
helm uninstall taisclann -n "$NS" --wait
kubectl get secret -n "$NS" taisclann-db-key >/dev/null || fail "the database key went with the uninstall"
kubectl get pvc -n "$NS" data-taisclann-0 >/dev/null || fail "the data volume went with the uninstall"
ok "uninstalling keeps the key and the data volume"
echo "All Kubernetes checks passed."
