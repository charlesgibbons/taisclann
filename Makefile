# Everything runs in containers: nothing is installed on the host except Docker.
COMPOSE ?= docker compose
GO_IMAGE ?= golang:1-bookworm
NODE_IMAGE ?= node:22-bookworm-slim
TOFU_IMAGE ?= ghcr.io/opentofu/opentofu:1.8.8
CLOUD ?=
ROUTE ?= vm

.PHONY: help up down logs key build dev test test-web lab-test lock clean backup tofu test-all test-app test-security test-pester test-upgrade

help: ## Show targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-10s %s\n", $$1, $$2}'

secrets/db_key:
	@mkdir -p secrets && chmod 700 secrets
	@docker run --rm alpine:3 sh -c 'head -c 32 /dev/urandom | base64 | tr -d "=\n" | tr "+/" "-_"' > secrets/db_key
	@chmod 600 secrets/db_key
	@echo "Created secrets/db_key. BACK IT UP SECURELY: without it the database cannot be read."

key: secrets/db_key ## Create the database encryption key if it does not exist

build: ## Build the image (runs all tests, including encrypted DuckDB)
	$(COMPOSE) build

up: secrets/db_key ## Build and start Taisclann on https://localhost:8443
	$(COMPOSE) up -d --build
	@echo "Taisclann is starting on https://localhost:8443 (self-signed certificate: your browser will warn)."

down: ## Stop Taisclann (data is kept in the taisclann-data volume)
	$(COMPOSE) down

logs: ## Follow the logs
	$(COMPOSE) logs -f taisclann

dev: secrets/db_key ## Hot-reloading UI on http://localhost:5173 against the API container
	$(COMPOSE) -f docker-compose.yml -f docker-compose.dev.yml up --build

test: ## Run the Go tests in a container
	docker run --rm -v "$(CURDIR)/backend:/src" -w /src $(GO_IMAGE) sh -c 'go mod tidy >/dev/null && go vet ./... && go test -count=1 ./...'

test-web: ## Type-check and build the front end in a container
	docker run --rm -v "$(CURDIR)/frontend:/src" -w /src $(NODE_IMAGE) sh -c 'npm ci --no-audit --no-fund && npm run build'

lab-test: ## Run discovery end to end against the lab, in a throwaway instance (see lab/README.md)
	lab/e2e.sh

# The test harness (test/README.md): every layer runs in containers.
test-all: ## The whole test harness: app, browsers, SSO, connectors, security, PowerShell, upgrade
	test/run.sh

test-app: ## Harness: API, three browser engines, single sign-on, connectors, secrets in logs
	test/run.sh app

test-security: ## Harness: Trivy, ZAP baseline and gitleaks
	test/run.sh security

test-pester: ## Harness: the PowerShell export scripts with mocked cmdlets
	TAISCLANN_IMAGE=none SKIP_BUILD=1 test/run.sh pester

test-upgrade: ## Harness: upgrade from the previous release, restart, backup and restore
	test/run.sh upgrade

probe: ## Build the probe for Linux, Windows and macOS into dist/probe, in a container
	docker run --rm -v "$(CURDIR)/backend:/src" -v "$(CURDIR)/dist/probe:/out" -w /src golang:1-bookworm sh -c \
	  'for t in linux/amd64 linux/arm64 windows/amd64 windows/arm64 darwin/amd64 darwin/arm64; do \
	     os=$${t%/*}; arch=$${t#*/}; ext=""; [ "$$os" = windows ] && ext=.exe; \
	     CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "-s -w" -o /out/taisclann-probe-$$os-$$arch$$ext ./cmd/taisclann-probe || exit 1; \
	   done'
	@ls -la dist/probe

lock: ## Write backend/go.sum (commit it for reproducible builds)
	docker run --rm -v "$(CURDIR)/backend:/src" -w /src $(GO_IMAGE) go mod tidy

backup: ## Stop, copy the encrypted database to ./backups, restart
	@mkdir -p backups
	$(COMPOSE) stop taisclann
	docker run --rm -v taisclann_taisclann-data:/data:ro -v "$(CURDIR)/backups:/out" alpine:3 \
	  sh -c 'd=/out/taisclann-$$(date +%Y%m%d-%H%M%S) && mkdir -p $$d && cp /data/taisclann.duckdb* $$d/'
	$(COMPOSE) start taisclann
	@echo "Backup written to ./backups. It is encrypted: keep secrets/db_key safe and separate from it."

clean: ## Stop and DELETE all data (asks first)
	@read -p "This deletes all Taisclann data. Type DELETE to continue: " a && [ "$$a" = "DELETE" ]
	$(COMPOSE) down -v

# Hosting on Civo, AWS, Google Cloud, Azure or OVHcloud (see deploy/README.md).
# Credentials come from deploy/credentials/<cloud>.env (and, for Google Cloud,
# deploy/credentials/gcp.json); the state stays in the set-up's folder.
tofu: ## OpenTofu in a container: make tofu CLOUD=aws ROUTE=vm ARGS="plan"
	@test -n "$(CLOUD)" || { echo "Say which cloud: make tofu CLOUD=civo|aws|gcp|azure|ovh ROUTE=vm|kubernetes ARGS=..."; exit 2; }
	@test -d deploy/opentofu/$(CLOUD)/$(ROUTE) || { echo "No set-up in deploy/opentofu/$(CLOUD)/$(ROUTE)"; exit 2; }
	@test -f deploy/credentials/$(CLOUD).env || { echo "Put $(CLOUD)'s credentials in deploy/credentials/$(CLOUD).env (see deploy/README.md)"; exit 2; }
	docker run --rm -it -v "$(CURDIR)/deploy:/deploy" -v "$(CURDIR)/deploy/credentials:/credentials:ro" \
	  --env-file deploy/credentials/$(CLOUD).env -w /deploy/opentofu/$(CLOUD)/$(ROUTE) $(TOFU_IMAGE) $(or $(ARGS),plan)
