#!/bin/sh
# Run every connection in lab/collector.lab.yaml once with a standalone
# collector. Pass -check to test access instead, or other collector flags
# such as "-once -connection lab-entra". See lab/README.md.
set -e
cd "$(dirname "$0")/.."
SECRETS="${LAB_SECRETS_DIR:-collector-secrets}"
[ -s "$SECRETS/collector_token" ] || { echo "$SECRETS/collector_token is missing: see lab/README.md, option B" >&2; exit 1; }
[ -s "$SECRETS/taisclann-ca.crt" ] || { echo "$SECRETS/taisclann-ca.crt is missing: see lab/README.md, option B" >&2; exit 1; }
NETWORK="${LAB_NETWORK:-$(basename "$PWD")_default}"
[ $# -gt 0 ] || set -- -once
# The LAB_* values are the lab's fixed, public test passwords, not real secrets.
exec docker run --rm --network "$NETWORK" --entrypoint taisclann-collector \
  -v "$PWD/lab/collector.lab.yaml:/etc/taisclann/collector.yaml:ro" \
  -v "$PWD/$SECRETS:/run/secrets:ro" \
  -v "$PWD/collector-inputs:/data/inputs:ro" \
  -e LAB_ASSET_TOKEN=lab-asset-token \
  -e LAB_GRAPH_CLIENT_SECRET=lab-client-secret \
  -e LAB_STEAMPIPE_PASSWORD=lab-steampipe-password \
  -e LAB_NEO4J_PASSWORD=lab-neo4j-password \
  -e LAB_SN_PASSWORD=lab-sn-password \
  -e LAB_LANSWEEPER_TOKEN=lab-lansweeper-token \
  -e LAB_JAMF_CLIENT_SECRET=lab-jamf-secret \
  -e LAB_OKTA_TOKEN=lab-okta-token \
  -e LAB_VCENTER_PASSWORD=lab-vc-password \
  -e LAB_GITHUB_TOKEN=lab-github-token \
  "${TAISCLANN_IMAGE:-taisclann:local}" standalone -config /etc/taisclann/collector.yaml "$@"
