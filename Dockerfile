# syntax=docker/dockerfile:1.7
# Taisclann: one container with the Go API, the built React app and the
# DuckDB extensions it needs. Nothing is downloaded at runtime.

ARG VERSION=dev
# Pinned tools for the optional scanner image (see its stage below).
ARG TRIVY_IMAGE=aquasec/trivy:0.58.1
ARG NUCLEI_IMAGE=projectdiscovery/nuclei:v3.3.7

# ---- web front end ----
# The built front end is the same on every architecture, so build it once,
# natively, rather than under emulation.
FROM --platform=$BUILDPLATFORM node:22-bookworm-slim AS web
WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# ---- Go API (cgo is required by DuckDB) ----
FROM golang:1-bookworm AS api
ARG VERSION
WORKDIR /src/backend
COPY backend/go.mod backend/go.sum* ./
RUN if [ -f go.sum ]; then go mod download; fi
COPY backend/ ./
RUN if [ ! -f go.sum ]; then go mod tidy; fi
ENV CGO_ENABLED=1
RUN go vet ./... && go build -trimpath \
      -ldflags "-s -w -X github.com/charlesgibbons/taisclann/backend/internal/api.Version=${VERSION}" \
      -o /out/taisclann ./cmd/taisclann \
 && go build -trimpath -ldflags "-s -w -X github.com/charlesgibbons/taisclann/backend/internal/collector.Version=${VERSION}" \
      -o /out/taisclann-collector ./cmd/taisclann-collector \
 && go build -trimpath -ldflags "-s -w -X github.com/charlesgibbons/taisclann/backend/internal/api.Version=${VERSION}" \
      -o /out/taisclann-control ./cmd/taisclann-control \
 && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/taisclann-scanner ./cmd/taisclann-scanner
# The probe, for every platform it runs on, served to hosts from Taisclann.
RUN for t in linux/amd64 linux/arm64 windows/amd64 windows/arm64 darwin/amd64 darwin/arm64; do \
      os=${t%/*}; arch=${t#*/}; ext=""; [ "$os" = windows ] && ext=.exe; \
      CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath \
        -ldflags "-s -w -X github.com/charlesgibbons/taisclann/backend/internal/probe.Version=${VERSION}" \
        -o /out/probe/taisclann-probe-$os-$arch$ext ./cmd/taisclann-probe || exit 1; \
    done
# Install the DuckDB httpfs extension (OpenSSL-backed encryption) into the image.
RUN TAISCLANN_DUCKDB_EXTENSION_DIR=/out/duckdb-extensions /out/taisclann install-extensions
# Run the test suite, including the encrypted DuckDB store, as part of the build.
RUN TAISCLANN_DUCKDB_EXTENSION_DIR=/out/duckdb-extensions go test -count=1 ./... > /out/test-report.txt 2>&1 \
    || (cat /out/test-report.txt; exit 1)

# ---- collector with the Steampipe MCP server ----
# For the "Steampipe (MCP)" connection: a collector that may start Turbot's
# Steampipe MCP server, and no other program. Build it with
#   docker build --target collector-mcp -t taisclann-collector-mcp .
FROM node:22-bookworm-slim AS collector-mcp
ARG STEAMPIPE_MCP_VERSION=0.3.0
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && npm install -g --omit=dev "@turbot/steampipe-mcp@${STEAMPIPE_MCP_VERSION}" \
 && npm cache clean --force \
 && mkdir -p /data && chown 65532:65532 /data && chmod 700 /data
COPY --from=api /out/taisclann-collector /usr/local/bin/taisclann-collector
ENV TAISCLANN_DATA_DIR=/data \
    TAISCLANN_MCP_SERVERS='{"steampipe":{"command":"mcp-server-steampipe"}}'
USER 65532:65532
VOLUME ["/data"]
ENTRYPOINT ["taisclann-collector"]
CMD ["run"]

# ---- scanner: Trivy and Nuclei, sandboxed ----
# Optional. Runs Trivy (images, from the registry) and Nuclei (public names)
# and sends what they find to Taisclann (docker-compose.scanners.yml). Build it with
#   docker build --target scanner -t taisclann-scanner .
FROM ${TRIVY_IMAGE} AS trivy
FROM ${NUCLEI_IMAGE} AS nuclei
FROM alpine:3.21 AS scanner
RUN apk add --no-cache ca-certificates \
 && mkdir -p /cache && chown 65532:65532 /cache
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=nuclei /usr/local/bin/nuclei /usr/local/bin/nuclei
COPY --from=api /out/taisclann-scanner /usr/local/bin/taisclann-scanner
ENV HOME=/cache TRIVY_CACHE_DIR=/cache/trivy XDG_CONFIG_HOME=/cache
USER 65532:65532
ENTRYPOINT ["taisclann-scanner"]

# ---- control plane ----
# For running Taisclann as a service, one instance per customer
# (docs/SAAS.md). Build it with
#   docker build --target control -t taisclann-control .
# It carries helm and kubectl (the Helm driver), the docker client (the
# Docker driver) and the chart.
FROM alpine/helm:3.16.4 AS helm
FROM docker:27-cli AS dockercli
FROM debian:bookworm-slim AS control
ARG VERSION
ARG KUBECTL_VERSION=v1.31.4
LABEL org.opencontainers.image.title="Taisclann control plane" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.source="https://github.com/charlesgibbons/taisclann"
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates libstdc++6 curl \
 && arch=$(dpkg --print-architecture) \
 && curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/${arch}/kubectl" \
 && echo "$(curl -fsSL "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/${arch}/kubectl.sha256")  /usr/local/bin/kubectl" | sha256sum -c - \
 && chmod 755 /usr/local/bin/kubectl \
 && apt-get purge -y curl && apt-get autoremove -y \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /data /opt/taisclann \
 && chown 65532:65532 /data && chmod 700 /data
COPY --from=helm /usr/bin/helm /usr/local/bin/helm
COPY --from=dockercli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=api /out/taisclann-control /usr/local/bin/taisclann-control
COPY --from=api /out/duckdb-extensions /opt/taisclann/duckdb-extensions
COPY deploy/helm/taisclann /opt/taisclann/helm/taisclann
ENV TAISCLANN_CONTROL_DATA_DIR=/data \
    TAISCLANN_DUCKDB_EXTENSION_DIR=/opt/taisclann/duckdb-extensions \
    TAISCLANN_CONTROL_HELM_CHART=/opt/taisclann/helm/taisclann \
    HOME=/tmp
USER 65532:65532
VOLUME ["/data"]
EXPOSE 9443 9080
ENTRYPOINT ["taisclann-control"]
CMD ["serve"]

# ---- runtime ----
FROM debian:bookworm-slim
ARG VERSION
LABEL org.opencontainers.image.title="Taisclann" \
      org.opencontainers.image.description="Open-source IT estate repository: systems, servers, licences, DNS and dependencies" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.source="https://github.com/charlesgibbons/taisclann"
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates libstdc++6 \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --system --gid 65532 taisclann \
 && useradd --system --uid 65532 --gid 65532 --home-dir /nonexistent --shell /usr/sbin/nologin taisclann \
 && mkdir -p /data /opt/taisclann \
 && chown 65532:65532 /data && chmod 700 /data
COPY --from=api /out/taisclann /usr/local/bin/taisclann
COPY --from=api /out/taisclann-collector /usr/local/bin/taisclann-collector
COPY --from=api /out/probe /opt/taisclann/probe
COPY --from=api /out/duckdb-extensions /opt/taisclann/duckdb-extensions
COPY --from=web /src/frontend/dist /opt/taisclann/web
ENV TAISCLANN_ADDR=:8443 \
    TAISCLANN_DATA_DIR=/data \
    TAISCLANN_STATIC_DIR=/opt/taisclann/web \
    TAISCLANN_PROBE_BUILDS=/opt/taisclann/probe \
    TAISCLANN_DUCKDB_EXTENSION_DIR=/opt/taisclann/duckdb-extensions \
    TAISCLANN_TLS_MODE=self-signed
USER 65532:65532
VOLUME ["/data"]
EXPOSE 8443
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD ["taisclann", "healthcheck"]
ENTRYPOINT ["taisclann"]
CMD ["serve"]
