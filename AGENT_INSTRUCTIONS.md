# Agent Instructions — UPD-002: Define the release manifest schema and signing model

## Task
UPD-002 (M8 Phase U0)

## Roadmap item
`docs/ROADMAP.md` M8 → Phase U0 → UPD-002

## Objective
Define a versioned, signed release manifest that describes the bundle, its artifacts, checksums, compatibility, and build metadata.

## Worktree / Branch
- Worktree: `../nginx-guard-update-manifest-schema`
- Branch: `feature/update-manifest-schema`

## Relevant documentation
- `AGENTS.md`
- `docs/ROADMAP.md` (M8, UPD-002, REC-001, REC-014)
- `docs/SPECIFICATION.md`
- `docs/RELEASE.md`
- `docs/MERGE-PRESERVATION.md`

## Expected files
- `docs/SPECIFICATION.md`
- `docs/RELEASE.md`
- `internal/update/manifest.go` (new)
- `deploy/release/build.sh`
- `deploy/release/verify.sh`

## Implementation
Manifest fields: `schema_version`, `version`, `commit`, `build_date`, `channel` (`stable`/`prerelease`), `min_schema_version`, `max_schema_version`, `arch`, `artifacts[]` (`name`, `sha256`, `size`), and `signature`. Canonical JSON encoding for signing. Ed25519 detached signature over the canonical manifest bytes. Document public-key pinning and rotation.

## Acceptance criteria
- The manifest schema is documented.
- Canonicalization is deterministic.
- The signing/verification contract is unambiguous.

## Testing
Golden manifest fixtures; canonicalization stability test.

## Verification
`go test ./internal/update/...` (once implemented).

## Constraints
- Do not implement the full checker/staging/apply pipeline.
- Do not add a new dependency unless justified; prefer the standard library (`crypto/ed25519`, `crypto/sha256`, `encoding/json`).
- Do not merge, rebase, or touch other worktrees.
- Commit to `feature/update-manifest-schema`.
