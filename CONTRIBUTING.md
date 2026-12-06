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

## Quality requirements

- Keep the daemon as the only future owner of firewall and SQLite access.
- Keep CLI and WebUI as API clients.
- Add tests for behavior changes and run `make verify` before review.
- Update the authoritative documents in `docs/` and `session.md` when behavior, architecture, schema, or roadmap status changes.
- Do not commit databases, logs, built binaries, node modules, or credentials.