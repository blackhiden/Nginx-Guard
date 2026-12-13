# Contributing to nginx-guard

## Prerequisites

- Go 1.26 or the version declared in `go.mod`.
- Node.js 22 or newer and pnpm 10 or newer for the WebUI.
- SQLite is bundled through the pure-Go database driver for local development.

## Development workflow

```bash
pnpm --dir web install
make fmt
make verify
make build
```

Validate the shipped example configuration without starting services:

```bash
go run ./cmd/nginx-guard config validate --file ./configs/config.example.yaml
```

Use a copied configuration with temporary socket and database paths when starting the daemon locally. Do not run firewall operations against a development host.

The daemon enforces restrictive configuration permissions when started. For a local copied configuration, use mode `0600` or `0640` and keep the database under a temporary directory. The optional metrics endpoint is loopback-only and must be enabled explicitly. The WebUI defaults to `0.0.0.0:8080`; use `--listen 127.0.0.1:8080` for local-only development and restrict access to the plaintext HTTP listener.

To inspect packaging artifacts without installing anything:

```bash
sh -n deploy/debian/install.sh
sh -n deploy/release/build.sh
sh -n deploy/release/verify.sh
systemd-analyze verify deploy/systemd/nginx-guardd.service deploy/systemd/nginx-guard-web.service
```

The release scripts generate and verify the signed manifest with `cmd/nginx-guard-release`, which reuses the `internal/update` schema. A local build without `NGINX_GUARD_SIGNING_KEY_FILE` writes an unsigned manifest and `verify.sh` checks the checksums only. To exercise the signed path locally, generate a throwaway Ed25519 key, write the base64 private key to a file, and set `NGINX_GUARD_SIGNING_KEY_FILE` for the build and `NGINX_GUARD_PUBLIC_KEY` for the verifier. Never commit a signing key. Run `go test ./cmd/nginx-guard-release/...` after changing the tool.

## Quality requirements

- Keep the daemon as the only future owner of firewall and SQLite access.
- Keep CLI and WebUI as API clients.
- Add tests for behavior changes and run `make verify` before review.
- Update the authoritative documents in `docs/` and `session.md` when behavior, architecture, schema, or roadmap status changes.
- Do not commit databases, logs, built binaries, node modules, or credentials.