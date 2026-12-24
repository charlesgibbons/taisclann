#!/usr/bin/env bash
# Taisclann's test harness: everything runs in containers (Docker only).
#
#   test/run.sh                 every layer (make test-all)
#   test/run.sh app security    just those layers
#
# Layers:
#   app        the instance, mock identity provider, WireMock and a collector,
#              then the pytest suite: API, browsers (Chromium, Firefox, WebKit
#              at desktop, tablet and phone sizes), accessibility, single
#              sign-on, connectors, and secrets in logs
#   security   Trivy (image), ZAP baseline (the running app), gitleaks (the repo)
#   pester     the PowerShell export scripts with mocked cmdlets, then the Go
#              adapters reading what they wrote
#   upgrade    the previous release's data upgraded, restarted, backed up and
#              restored (needs the published images from GitHub)
#
# Results: test/results/plan.json (every plan row with its tests), summary.md,
# report.html and each tool's own report. Every key, password and token here
# is a public test value for throwaway containers.
#
# Environment: TAISCLANN_IMAGE (default: build taisclann:local), BROWSERS
# (default "chromium firefox webkit"), UPGRADE_FROM (default 0.2.0), KEEP=1 to
# leave the containers running afterwards.
set -uo pipefail
cd "$(dirname "$0")"
TEST_DIR=$(pwd)
REPO=$(cd .. && pwd)
RESULTS="$TEST_DIR/results"
export RUNNER_IMAGE=${RUNNER_IMAGE:-taisclann-test-runner}
export TAISCLANN_IMAGE=${TAISCLANN_IMAGE:-taisclann:local}

BROWSERS=${BROWSERS:-chromium firefox webkit}
COMPOSE=(docker compose -p taisclann-harness -f "$TEST_DIR/docker-compose.test.yml")
LAYERS=${*:-app security pester upgrade}
TRIVY_IMAGE=aquasec/trivy:0.58.1
ZAP_IMAGE=ghcr.io/zaproxy/zaproxy:2.15.0
GITLEAKS_IMAGE=zricethezav/gitleaks:v8.21.2
PWSH_IMAGE=mcr.microsoft.com/powershell:7.4-ubuntu-22.04
GO_IMAGE=${GO_IMAGE:-golang:1-bookworm}
status=0

say() { printf '\n==> %s\n' "$*"; }

# record LAYER IDS OUTCOME DETAIL: a plan.json for a layer that isn't pytest.
record() {
  local dir="$RESULTS/$1" detail=${4//\\/\\\\}
  detail=${detail//\"/\\\"}
  mkdir -p "$dir"
  local rows="" id
  for id in ${2//,/ }; do
    rows+="${rows:+,}\"$id\":{\"status\":\"$3\",\"passed\":$([ "$3" = passed ] && echo 1 || echo 0),\"failed\":$([ "$3" = failed ] && echo 1 || echo 0),\"skipped\":$([ "$3" = skipped ] && echo 1 || echo 0),\"tests\":[{\"test\":\"$1\",\"outcome\":\"$3\",\"detail\":\"$detail\"}]}"
  done
  printf '{"finishedAt":"%s","plan":{%s}}\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$rows" > "$dir/plan-$(echo "$2" | tr ',' '-').json"
  [ "$3" = failed ] && status=1
  return 0
}

runner() { docker run --rm --network "container:$(app_container)" -v "$TEST_DIR:/test" -w /test/harness \
  -e TAISCLANN_URL=https://localhost:8443 -e REQUIRE_ALL=1 "$@"; }
app_container() { "${COMPOSE[@]}" ps -q taisclann; }

build_images() {
  if [ "$TAISCLANN_IMAGE" = taisclann:local ] && [ -z "${SKIP_BUILD:-}" ]; then
    say "Building taisclann:local"
    docker build -t taisclann:local "$REPO" || exit 1
  fi
  say "Building the test runner image"
  docker build -t "$RUNNER_IMAGE" "$TEST_DIR/harness" || exit 1
}

app_up() {
  rm -f "$TEST_DIR/.shared/join-code"
  "${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1
  say "Starting Taisclann and its mocks"
  "${COMPOSE[@]}" up -d --wait taisclann || { "${COMPOSE[@]}" logs; exit 1; }
  "${COMPOSE[@]}" up -d taisclann-short idp wiremock collector || exit 1
}

app_down() {
  [ -n "${KEEP:-}" ] && { say "KEEP is set: the harness is still running (docker compose -p taisclann-harness down -v to stop it)"; return; }
  "${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1
}

layer_app() {
  local args=() b
  for b in $BROWSERS; do args+=(--browser "$b"); done
  say "pytest: API, browsers (${BROWSERS}), single sign-on, connectors"
  runner "$RUNNER_IMAGE" pytest -m "not logs" "${args[@]}" --results-dir=/test/results/app --shared-dir=/test/.shared \
    --html=/test/results/report.html --self-contained-html || status=1
  "${COMPOSE[@]}" logs --no-color --no-log-prefix taisclann collector > "$RESULTS/logs.txt" 2>&1
  say "pytest: secrets in the logs"
  runner -e HARNESS_LOG_FILES=/test/results/logs.txt "$RUNNER_IMAGE" pytest -m logs test_zz_secrets.py \
    --results-dir=/test/results/logs || status=1
}

layer_security() {
  say "Trivy: critical vulnerabilities with a fix, in the image"
  if docker run --rm -v /var/run/docker.sock:/var/run/docker.sock "$TRIVY_IMAGE" image --scanners vuln \
       --severity CRITICAL --ignore-unfixed --exit-code 1 --no-progress "$TAISCLANN_IMAGE" > "$RESULTS/trivy.txt" 2>&1; then
    record security T73 passed "Trivy: no fixable critical vulnerabilities (results/trivy.txt)"
  else
    record security T73 failed "Trivy found fixable critical vulnerabilities, or could not run: see results/trivy.txt"
  fi
  say "ZAP baseline scan of the running instance"
  mkdir -p "$RESULTS/zap" && chmod 777 "$RESULTS/zap" && cp "$TEST_DIR/security/zap-rules.tsv" "$RESULTS/zap/"
  docker run --rm --network "container:$(app_container)" -v "$RESULTS/zap:/zap/wrk:rw" "$ZAP_IMAGE" \
    zap-baseline.py -t https://localhost:8443 -c zap-rules.tsv -r zap.html -J zap.json -I > "$RESULTS/zap/zap.txt" 2>&1
  case $? in
    0) record security T72 passed "ZAP baseline: no failures (results/zap/zap.html); a baseline scan, not a penetration test" ;;
    *) record security T72 failed "ZAP baseline reported failures or could not run: see results/zap/zap.txt" ;;
  esac
  say "gitleaks: secrets committed to the repository"
  if docker run --rm -v "$REPO:/repo:ro" "$GITLEAKS_IMAGE" dir /repo --config /repo/.gitleaks.toml --no-banner --redact \
       > "$RESULTS/gitleaks.txt" 2>&1; then
    record security T74 passed "gitleaks: no secrets in the working tree"
  else
    record security T74 failed "gitleaks found something, or could not run: see results/gitleaks.txt"
  fi
}

layer_pester() {
  say "Pester: the PowerShell export scripts, cmdlets mocked"
  rm -rf "$RESULTS/pester-exports" && mkdir -p "$RESULTS/pester-exports"
  if docker run --rm -v "$REPO:/repo" -w /repo/test/results -e PESTER_EXPORTS=/repo/test/results/pester-exports "$PWSH_IMAGE" \
       pwsh -NoProfile -Command "Install-Module Pester -RequiredVersion 5.6.1 -Force -Scope CurrentUser -SkipPublisherCheck; \
         \$c = New-PesterConfiguration; \$c.Run.Path = '/repo/test/powershell'; \$c.Run.Exit = \$true; \$c.Output.Verbosity = 'Detailed'; \
         \$c.TestResult.Enabled = \$true; \$c.TestResult.OutputPath = '/repo/test/results/pester.xml'; Invoke-Pester -Configuration \$c" \
       2>&1 | tee "$RESULTS/pester.txt"; then
    record pester T60,T61 passed "Pester: the export scripts with mocked cmdlets (results/pester.txt)"
  else
    record pester T60,T61 failed "Pester failed: see results/pester.txt"
    return
  fi
  say "Go adapters reading what the scripts wrote"
  if docker run --rm -v "$REPO/backend:/src" -v "$RESULTS/pester-exports:/exports:ro" -w /src -e PESTER_EXPORTS=/exports "$GO_IMAGE" \
       sh -c 'go test -count=1 -run TestWindowsExportsFromPester -v ./internal/adapters/' > "$RESULTS/pester-go.txt" 2>&1; then
    record pester-go T60,T61 passed "the Go adapters read the scripts' files (results/pester-go.txt)"
  else
    record pester-go T60,T61 failed "the Go adapters could not read the scripts' files: see results/pester-go.txt"
  fi
}

layer_upgrade() {
  say "Upgrade from ${UPGRADE_FROM:-0.2.0}, restart, backup and restore"
  RUNNER_IMAGE=$RUNNER_IMAGE RESULTS=$RESULTS "$TEST_DIR/upgrade/upgrade.sh" || status=1
}

mkdir -p "$RESULTS"
build_images
case " $LAYERS " in *" app "*|*" security "*) app_up ;; esac
for layer in $LAYERS; do
  case $layer in
    app|security|pester|upgrade) "layer_$layer" ;;
    *) echo "unknown layer $layer (app, security, pester, upgrade)"; exit 2 ;;
  esac
done
case " $LAYERS " in *" app "*|*" security "*) app_down ;; esac

say "Results"
docker run --rm -v "$TEST_DIR:/test" "$RUNNER_IMAGE" python3 /test/harness/merge_results.py /test/results || status=1
exit $status
