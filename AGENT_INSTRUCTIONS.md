# Agent Instructions — UPD-012: Implement bundle layout validation and bounded size checks

## Task
UPD-012 (M8 Phase U1)

## Roadmap item
`docs/ROADMAP.md` M8 → Phase U1 → UPD-012

## Objective
Validate that the staged bundle contains exactly the expected files and no unsafe paths.

## Worktree / Branch
- Worktree: `../nginx-guard-update-bundle-validation`
- Branch: `feature/update-bundle-validation`

## Relevant documentation
- `AGENTS.md`
- `docs/ROADMAP.md` (M8, UPD-012, REC-010)
- `docs/SPECIFICATION.md` §15
- `docs/RELEASE.md` (bundle layout)
- `docs/MERGE-PRESERVATION.md`

## Expected files
- `internal/update/bundle.go` (new)
- `internal/update/bundle_test.go` (new)

## Implementation
Reject absolute paths, `..` traversal, symlinks, hardlinks, device files, and unexpected entries. Require `bin/nginx-guard`, `bin/nginx-guardd`, `bin/nginx-guard-web`, `web/index.html`, the systemd units, the tmpfiles file, and the configuration templates. Enforce `update.max_bundle_bytes` and a per-file cap. Check available disk space before staging. Prefer a typed, allowlisted extraction over a generic unzip.

## Acceptance criteria
- Path-traversal, symlink, and oversized bundles are refused.
- The expected layout is enforced.

## Testing
Malicious archive fixtures; disk-space simulation.

## Verification
`go test ./internal/update/...`.

## Constraints
- Do not implement the checker/staging/apply pipeline.
- Do not add a new dependency; use the standard library (`archive/tar`, `compress/gzip`, `io/fs`).
- Do not merge, rebase, or touch other worktrees.
- Commit to `feature/update-bundle-validation`.
