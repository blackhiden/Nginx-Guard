# Release and packaging workflow

## Reproducible build

Builds use the Go version in `go.mod`, Node.js 22 or newer, and the pinned pnpm lockfile. Run from a clean checkout with dependencies already available to the build environment:

```bash
NGINX_GUARD_VERSION=v0.1.0 \
NGINX_GUARD_COMMIT="$(git rev-parse HEAD)" \
NGINX_GUARD_BUILD_DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
./deploy/release/build.sh
./deploy/release/verify.sh dist
```

The script uses `go build -trimpath`, injects `internal/build.Version`, builds all three Go binaries, builds the frontend from `pnpm-lock.yaml`, and copies only deployment examples and configuration templates into `dist/`.

## Layout

```text
dist/
├── bin/nginx-guard
├── bin/nginx-guardd
├── bin/nginx-guard-web
├── web/
├── configs/config.example.yaml
├── configs/policies.d/web-abuse-default.example.yaml
├── nginx-guardd.service
├── nginx-guard-web.service
├── nginx-guard.tmpfiles
├── install-debian.sh
├── nginx/
├── prometheus/
└── BUILD-METADATA
```

The Debian installer creates locked `nginx-guard` daemon, `nginx-guard-cli`, and `nginx-guard-web` identities; installs the binaries, assets, safe first-run configuration, systemd units, and tmpfiles entry; and enables both units, starting or restarting both services unless `--no-start` is supplied (which leaves already-running services untouched). It preserves existing database state and refuses existing configuration whose socket/database/peer UID values do not match the packaged service layout. The initial configuration uses `observe_only` sources and keeps nftables disabled. The CLI is not granted a capability. The WebUI is not granted `CAP_NET_ADMIN` and never receives SQLite access. The daemon unit alone is allowed the nftables netlink family.

## Verification checklist

- [ ] `gofmt -w ./cmd ./internal ./tests`
- [ ] `go test ./...`
- [ ] `go test -race ./...`
- [ ] `go vet ./...`
- [ ] `go build ./...`
- [ ] `make verify`
- [ ] `make build`
- [ ] `pnpm --dir web format`
- [ ] `pnpm --dir web lint`
- [ ] `pnpm --dir web test`
- [ ] `pnpm --dir web build`
- [ ] `go test ./tests/networkns -v`
- [ ] `systemd-analyze verify` on the target distribution's unit files
- [ ] `deploy/release/verify.sh dist`
- [ ] No database, WAL file, logs, access logs, secrets, credentials, tokens, or host-specific validation evidence in the release artifact
- [ ] Version output matches `NGINX_GUARD_VERSION`

The private network-namespace test is the only destructive nftables verification permitted by this repository. It must never be replaced with a test against a developer or production host firewall.