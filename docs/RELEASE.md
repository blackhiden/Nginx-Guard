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

The script uses `go build -trimpath`, injects `internal/build.Version`, builds all three Go binaries, builds the frontend from `pnpm-lock.yaml`, and copies only deployment examples and configuration templates into `dist/`. It then writes `release.json` with the SHA-256 and size of every bundle file and, when a signing key is available, signs it with Ed25519 and writes the detached `release.json.sig`.

The release signing key is supplied through `NGINX_GUARD_SIGNING_KEY_FILE`, a path to a file containing the base64 Ed25519 private key. The key is held only in CI secrets and never enters the repository. A local build without the key writes an unsigned manifest and prints a warning; `verify.sh` then checks the artifact checksums only. Set `NGINX_GUARD_PUBLIC_KEY` (base64 Ed25519 public key) or `NGINX_GUARD_SIGNING_KEY_FILE` to make `verify.sh` require and verify the signature.

Optional manifest metadata can be overridden with `NGINX_GUARD_CHANNEL` (`stable` or `prerelease`), `NGINX_GUARD_ARCH` (default `linux/amd64`), `NGINX_GUARD_MIN_SCHEMA`, and `NGINX_GUARD_MAX_SCHEMA`.

## GitHub Actions release

`.github/workflows/release.yml` builds and publishes the Linux `amd64` bundle when a valid `v`-prefixed semantic-version tag is pushed. The workflow runs `make verify` and Go race tests, writes the `NGINX_GUARD_SIGNING_KEY` secret to a temporary key file, builds the bundle using the tag as `NGINX_GUARD_VERSION`, runs the release verifier and checks the CLI's embedded version, then attaches the `.tar.gz` bundle, its SHA-256 checksum, `release.json`, and `release.json.sig` to a GitHub Release with generated notes. The publish job checks out the triggering tag before running `gh release create --verify-tag`, which needs a local Git repository and tag. Semantic-version prerelease tags are published as prereleases. The build job has read-only repository permissions; only the publish job receives `contents: write`. The repository or organization Actions policy must allow that job-level token permission.

The workflow fails when the signing secret is missing, when the manifest signature does not verify, or when an artifact checksum does not match. It also runs two tamper checks: it appends bytes to a copied binary and replaces a copied signature, and fails if the verifier accepts either bundle. The private key is written to `$RUNNER_TEMP` with `umask 077` and is never committed or uploaded.

To publish, create and push a version tag after the commit is ready:

```bash
git tag -a v1.2.3 -m "Release v1.2.3"
git push origin v1.2.3
```

The tag push starts the workflow; do not run the publish job manually against an unreviewed tag. Each tag can create its GitHub Release only once. The workflow has not been used to publish a release from this repository yet.

## Signed release manifest

Every release publishes a signed manifest (`release.json`) and a detached Ed25519 signature (`release.json.sig`) alongside the tarball and SHA-256 checksum. The manifest lists the version, commit, build date, channel, compatible schema range, architecture, and every artifact with its SHA-256 and size. The signature is over the canonical manifest bytes with the `signature` field omitted; artifacts are sorted by name so the encoding is deterministic.

The manifest is generated and verified by `cmd/nginx-guard-release`, which reuses the `internal/update` schema and signing contract (`Manifest`, `Artifact`, `SignManifest`, `VerifyManifest`, `VerifyBundle`, `ValidateBundleDirectory`). The command is a build tool and is not part of the installed bundle.

```bash
# Sign an existing bundle with a base64 Ed25519 private key file.
go run ./cmd/nginx-guard-release sign \
  --dir dist \
  --version v1.2.3 \
  --commit "$(git rev-parse HEAD)" \
  --build-date "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --key-file /path/to/signing-key

# Verify the signature and every artifact checksum.
NGINX_GUARD_PUBLIC_KEY="$(cat /path/to/public-key)" \
  go run ./cmd/nginx-guard-release verify --dir dist --require-signature
```

`release.json` includes the signature field and `release.json.sig` holds the same detached signature. The verifier rejects a bundle when the two signatures differ, when the signature does not verify against the pinned public key, when an artifact checksum or size does not match, or when the bundle layout is not the expected allowlisted set. The manifest and signature are excluded from the artifact list so the manifest never has to describe itself.

The release private key is held only in CI secrets and never enters the repository. The daemon pins the matching public key in `update.public_key`. Key rotation uses a transition window: publish a manifest signed by the new key, distribute the new public key, then retire the old key. The existing tarball/checksum contract is preserved for backward compatibility.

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
├── BUILD-METADATA
├── release.json
└── release.json.sig
```

The bundle does not yet include the `nginx-guard-update` helper, the `deploy/update/*` systemd units, or the release public-key file. The self-update helper must be installed separately through the deployment's approved configuration-management process until the release pipeline and installer package it; see `docs/ARCHITECTURE.md` §15 residual risks.

The Debian installer creates locked `nginx-guard` daemon, `nginx-guard-cli`, and `nginx-guard-web` identities; installs the binaries, assets, safe first-run configuration, systemd units, and tmpfiles entry; and enables both units, starting or restarting both services unless `--no-start` is supplied (which leaves already-running services untouched). It preserves existing database state and refuses existing configuration whose socket/database/peer UID values do not match the packaged service layout. The initial configuration uses `observe_only` sources and keeps nftables disabled. The CLI is not granted a capability. The WebUI is not granted `CAP_NET_ADMIN` and never receives SQLite access. The daemon unit alone is allowed the nftables netlink family. The WebUI systemd unit listens on `0.0.0.0:8080` by default and serves plaintext HTTP; restrict the port to trusted networks or change the unit to bind to loopback behind a TLS-terminating reverse proxy. The installer warns that it does not configure the host firewall or TLS.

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
- [ ] `go test ./cmd/nginx-guard-release/...`
- [ ] `release.json` signature verifies against the pinned public key
- [ ] `release.json.sig` matches the signature in `release.json`
- [ ] A tampered artifact and a tampered signature are both rejected
- [ ] No database, WAL file, logs, access logs, secrets, credentials, tokens, or host-specific validation evidence in the release artifact
- [ ] Version output matches `NGINX_GUARD_VERSION`

The private network-namespace test is the only destructive nftables verification permitted by this repository. It must never be replaced with a test against a developer or production host firewall.