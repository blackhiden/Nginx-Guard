# Merge Preservation: Self-Update Feature

**Purpose:** Preserve the nginx-guard self-update feature when this repository merges changes from `upstream`.
**Feature domain:** `update`
**Status:** Design gate decided (UPD-001). Manifest, verification, checker, staging, the daemon update routes (UPD-023), the CLI update commands (UPD-024), the privileged helper verification gate (UPD-030), the apply procedure (UPD-031), the daemon apply route and marker (UPD-032), durable update result recovery (UPD-033), and admin rollback with bounded retention (UPD-034) are implemented. This document is the preservation contract for the feature; it is updated whenever the feature domain changes.
**Status:** Design gate decided (UPD-001). Manifest, verification, checker, staging, the privileged helper verification gate (UPD-030), the apply procedure (UPD-031), the daemon apply route and marker (UPD-032), durable update result recovery (UPD-033), and admin rollback with bounded retention (UPD-034) are implemented. This document is the preservation contract for the feature; it is updated whenever the feature domain changes.
**Status:** Design gate decided (UPD-001). Manifest, verification, checker, staging, the privileged helper verification gate (UPD-030), the daemon apply authorization route and marker (UPD-032), the apply procedure (UPD-031), durable update result recovery (UPD-033), admin rollback with bounded retention (UPD-034), and the CLI apply command (UPD-040) are implemented. This document is the preservation contract for the feature; it is updated whenever the feature domain changes.
**Status:** Design gate decided (UPD-001). Manifest, verification, checker, staging, the privileged helper verification gate (UPD-030), the daemon apply authorization route and marker (UPD-032), the apply procedure (UPD-031), durable update result recovery (UPD-033), admin rollback with bounded retention (UPD-034), the WebUI update view and API client (UPD-041), and the WebUI progress, error, and degraded states (UPD-042) are implemented. This document is the preservation contract for the feature; it is updated whenever the feature domain changes.

## 1. Why this document exists

This repository is a fork that periodically merges from `upstream`. The self-update feature is a local addition that upstream may not have. A naive merge can drop, duplicate, or partially re-apply the feature. This document defines the feature's domain, its owned files, its shared-file touchpoints, and the rules for resolving conflicts so the feature survives every merge.

The feature is partially implemented. The paths below are the feature domain; update this document in the same change that creates or moves a file.

## 2. Feature domain map

### 2.1 Feature-owned files (new; upstream will not have them)

| Path | Purpose |
|---|---|
| `internal/update/` | Update domain: manifest, verification, staging, apply, rollback, state |
| `cmd/nginx-guard-release/` | Release manifest signing and verification build tool |
| `cmd/nginx-guard-update/` | Privileged apply/rollback helper |
| `deploy/update/` | systemd `.path`/`.service` units for the helper |
| `internal/store/sqlite/migrations/0005_update_state.sql` | Durable update state and history |
| `web/src/update.ts` (not created; the update view lives in the shared `web/src/main.ts` and `web/src/router.ts`) | WebUI update view |
| `tests/update/` | End-to-end update tests |
| `docs/MERGE-PRESERVATION.md` | This document |

### 2.2 Shared files modified by the feature (upstream may also change them)

| Path | Feature change | Merge rule |
|---|---|---|
| `internal/config/config.go` | Add `UpdateConfig` and `Config.Update` | Re-apply the `UpdateConfig` struct and field; keep upstream fields |
| `internal/config/validate.go` | Add update validation | Re-apply the update validation block; keep upstream validation |
| `internal/control/dto.go` | Add update route constants and DTOs | Re-apply the update constants/DTOs; keep upstream routes |
| `internal/control/server.go` | Add update routes and authorization | Re-apply the update handlers; keep upstream handlers |
| `internal/control/client.go` | Add update client methods, `ForwardStream`, and forward paths | Re-apply the update methods, `ForwardStream`, and `allowedForwardPath` entries |
| `internal/cli/root.go` | Add the `update` command group and usage | Re-apply the `update` case and usage lines |
| `internal/web/server.go` | Add update routes to `webAPIPath` | Re-apply the update route entries |
| `internal/app/daemon.go` | Wire the update service | Re-apply the update wiring; keep upstream wiring |
| `internal/app/update.go` | Add the update service, apply authorization, and marker writer | Re-apply the update service and apply authorization; keep upstream services |
| `internal/store/store.go` | Add update repository interfaces | Re-apply the interfaces |
| `internal/store/sqlite/repositories.go` | Add update repositories | Re-apply the repositories |
| `internal/auth/auth.go` | Add `PermissionManageUpdates` | Re-apply the permission and role mapping |
| `web/src/api.ts` | Add update API methods | Re-apply the methods |
| `web/src/contracts.ts` | Add update contracts | Re-apply the contracts |
| `web/src/main.ts` | Add the update view and route | Re-apply the view and route |
| `web/src/router.ts` | Add the `update` route | Re-apply the route |
| `deploy/release/build.sh` | Generate and sign the manifest | Re-apply the manifest step |
| `deploy/release/verify.sh` | Verify the manifest | Re-apply the verification step |
| `.github/workflows/release.yml` | Publish the manifest and signature | Re-apply the publish step |
| `deploy/systemd/nginx-guardd.service` | Versioned `ExecStart` (`current/nginx-guardd`) | Re-apply the `ExecStart` change |
| `deploy/systemd/nginx-guard-web.service` | Versioned `ExecStart` and `--assets .../current` | Re-apply the `ExecStart`/`--assets` change |
| `deploy/debian/install.sh` | Versioned layout, `current` symlinks, and update units | Re-apply the installer changes |
| `docs/ARCHITECTURE.md`, `docs/SPECIFICATION.md`, `docs/SCHEMA.md`, `docs/CODE_GRAPH.md`, `docs/OPERATIONS.md`, `docs/RELEASE.md`, `README.md`, `CHANGELOG.md` | Feature documentation | Re-apply the feature sections; keep upstream sections |

### 2.3 Dependency boundary

The update domain may import:

- `internal/build` (version metadata)
- `internal/config` (typed configuration)
- `internal/store` (repository interfaces)
- `internal/control` (transport DTOs, only in the adapter layer)

The update domain must not import:

- `internal/firewall` or `internal/firewall/nftables`
- `internal/policy`, `internal/detect`, or `internal/aggregate`
- `internal/cli` or `internal/web`

The privileged helper (`cmd/nginx-guard-update`) may import `internal/update` and the standard library only. It must not import `internal/firewall` or open SQLite.

### 2.4 Decided privileged apply mechanism (UPD-001)

The design gate resolved Q1, Q4, and Q5:

- **Q1 — Apply authority:** the `admin` role requests the apply; a root-owned helper executes it. The daemon never executes the apply itself.
- **Q4 — Apply trigger:** a root-owned systemd `.path` unit watches a daemon-written, signed authorization marker. The WebUI and CLI never need root.
- **Q5 — Layout:** versioned install layout (`/usr/libexec/nginx-guard/versions/<version>/` and `/usr/share/nginx-guard/web/versions/<version>/`) with a `current` symlink that the helper flips atomically.

The authorization marker is a bounded JSON document containing the bundle hash, target version, a random nonce, a timestamp, and the actor. It is the only input the root helper trusts; the helper re-verifies the marker, the manifest signature, and every artifact checksum immediately before swapping. The `.path` unit watches the marker; the `.service` unit is `Type=oneshot`, `User=root`, `ProtectSystem=strict`, with `ReadWritePaths` limited to the install and staging directories.

Rejected alternatives: an in-process daemon updater (would require root or self-replacement), a WebUI-triggered `systemctl`/shell path (would give the browser-facing process privileged execution), checksum-only verification (does not prove authenticity), and a flat install layout with snapshot/restore (less atomic than the versioned layout).

## 3. Merge procedure

1. Fetch and merge `upstream` into the local branch using the project's normal Git Flow.
2. Resolve conflicts in feature-owned files by keeping the local feature version.
3. Resolve conflicts in shared files by re-applying the feature hunks listed in section 2.2 on top of the upstream version. Do not replace the upstream file wholesale.
4. Re-run the feature verification in section 5.
5. Update `session.md` with the merge result and any re-applied hunks.
6. Do not delete the feature to make a merge pass. If upstream conflicts with the feature's security model, stop and document the conflict.

## 4. Conflict resolution rules

- **Never drop the feature.** If a shared-file conflict is ambiguous, keep both behaviors and re-apply the feature hunk.
- **Never weaken security invariants.** The daemon remains the only privileged application process; the WebUI never gains root or `CAP_NET_ADMIN`; the helper never accepts arbitrary shell commands or filesystem paths.
- **Never duplicate routes or DTOs.** If upstream added a similar route, reconcile to one typed contract.
- **Never renumber migrations silently.** `0005_update_state` stays `0005`; if upstream adds a migration with the same number, renumber the feature migration to the next free number and update the embed order and this document.
- **Never rewrite the manifest schema silently.** Bump `schema_version` and document the change.
- **Never commit secrets.** The Ed25519 private key stays in CI secrets and never enters the repository.

## 5. Post-merge verification

```bash
gofmt -l ./cmd ./internal ./tests
go build ./...
go vet ./...
go test ./...
go test -race ./...
make verify
pnpm --dir web format
pnpm --dir web lint
pnpm --dir web test
pnpm --dir web build
sh -n deploy/release/build.sh deploy/release/verify.sh deploy/debian/install.sh
systemd-analyze verify deploy/systemd/*.service deploy/update/*.service
```

Feature-specific checks:

- `go test ./internal/update/...`
- `go test ./tests/update/...` (disposable environment only)
- `./deploy/release/build.sh && ./deploy/release/verify.sh dist`
- Confirm `nginx-guard update status` and the WebUI update view still work.

## 6. Known upstream touchpoints and risks

- Upstream may change the control API route set; re-apply the update routes and the `allowedForwardPath`/`webAPIPath` entries.
- Upstream may change the systemd units; re-apply the versioned `ExecStart`/`--assets` changes if adopted.
- Upstream may change the installer; re-apply the versioned layout and update-unit installation.
- Upstream may change the release workflow; re-apply the manifest generation, signing, and publish steps.
- Upstream may change the schema; renumber the feature migration if needed and re-run the migration tests.
- Upstream may change the readiness contract; re-apply the apply-time readiness gate.

## 7. Ownership

- Feature owner: the local fork maintainer.
- Reviewers: a security reviewer for the privileged helper and signing model; the release maintainer for the manifest and CI.
- This document is updated whenever the feature domain changes.
