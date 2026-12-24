# Contributing to Taisclann

Thank you for helping. This project keeps contributors' machines clean: you need only Docker.

## Development loop

```sh
make dev        # API container plus a hot-reloading UI on http://localhost:5173
make test       # Go vet and tests (including encrypted DuckDB) in a golang container
make test-web   # front-end type-check and build in a node container
make lab-test   # discovery end to end against the lab, in a throwaway instance
make test-all   # the test harness: browsers, single sign-on, connectors, security, PowerShell, upgrade (test/README.md)
make lock       # update backend/go.sum after changing Go dependencies
```

If you prefer local toolchains, the backend is a normal Go module (`backend/`) and the front end is a normal Vite project (`frontend/`). Tests that do not need DuckDB run with `go test -tags nodb ./...`.

## Guidelines

- **Security first.** This application stores sensitive organisational data. New endpoints must check a permission with `need(...)`, write to the audit log when they change something, bind all values as parameters, and validate names. Include tests for the refusal cases, not just the happy path.
- **Keep dependencies minimal.** Prefer the Go standard library. Discuss new dependencies in an issue first.
- **Schemaless by design.** Do not add validation that rejects attributes. Use the metamodel to guide rather than to constrain.
- Run `gofmt` and keep `go vet` and the TypeScript build clean.
- Write user-facing text in plain British English.
- **Adapters** follow the checklist in [docs/DISCOVERY.md](docs/DISCOVERY.md#writing-an-adapter): read-only access listed in the manifest, stable keys, match fields, complete types, pagination and throttling, and no more personal data than needed. Test them with `internal/adaptertest`, against a fake or emulated source; never commit real credentials or unscrubbed responses.

## Pull requests

1. Open an issue for anything bigger than a small fix.
2. Keep each pull request focused, with tests.
3. CI must pass: Go tests with the race detector, `govulncheck`, the front-end build, `npm audit`, the image build and the lab end-to-end test (`lab/e2e.sh`).

By contributing you agree that your contributions are licensed under the Apache License 2.0.

Please report security issues privately: see [SECURITY.md](SECURITY.md).

## Releasing

1. On `main`, with CI passing, add a section for the new version at the top of [CHANGELOG.md](CHANGELOG.md), with what changed and anything people must do when upgrading. Commit and push it.
2. Tag the commit and push the tag: `git tag -a v0.2.0 -m "Taisclann 0.2.0" && git push origin v0.2.0`.
3. The Release workflow runs the lab end-to-end test on the tagged code, builds the image natively for amd64 and arm64, publishes it to `ghcr.io/charlesgibbons/taisclann` (tagged `0.2.0`, `0.2` and `latest`) and creates the GitHub release from the changelog. Nothing is published if the test fails.
