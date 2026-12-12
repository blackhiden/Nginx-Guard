# Agent Instructions — UPD-003: Define the update state machine, config schema, and durable state

## Task
UPD-003 (M8 Phase U0)

## Roadmap item
`docs/ROADMAP.md` M8 → Phase U0 → UPD-003

## Objective
Define the update lifecycle states, the `update:` configuration section, and the durable state needed for status, history, and rollback.

## Worktree / Branch
- Worktree: `../nginx-guard-update-state-config`
- Branch: `feature/update-state-config`

## Relevant documentation
- `AGENTS.md`
- `docs/ROADMAP.md` (M8, UPD-003, REC-007, REC-008, REC-010)
- `docs/SPECIFICATION.md`
- `docs/SCHEMA.md`
- `docs/MERGE-PRESERVATION.md`

## Expected files
- `docs/SPECIFICATION.md`
- `docs/SCHEMA.md`
- `internal/config/config.go`
- `internal/config/validate.go`
- `internal/store/store.go`
- `internal/store/sqlite/migrations/0005_update_state.sql` (new)
- `internal/store/sqlite/repositories.go`

## Implementation
States: `disabled`, `idle`, `checking`, `available`, `downloading`, `staged`, `applying`, `applied`, `failed`, `rolled_back`. Config: `update.enabled`, `update.manifest_url`, `update.channel`, `update.pinned_version`, `update.staging_dir`, `update.max_bundle_bytes`, `update.check_interval`, `update.public_key`, `update.allow_prerelease`. Durable tables: `update_state` (single row: current/staged version, staged path, staged SHA-256, state, last check, last error) and `update_history` (append-only: from/to version, state, actor, timestamps, detail). Migration `0005_update_state` is forward-only.

## Acceptance criteria
- The state machine, config bounds, and schema are documented.
- Validation rejects unsafe values.
- The migration is forward-only and tested against a fresh and upgraded database.

## Testing
Config validation tests; migration upgrade test from `0004` to `0005`; repository tests.

## Verification
`go test ./internal/config/... ./internal/store/sqlite/...`.

## Constraints
- Do not implement the checker/staging/apply pipeline.
- Do not modify migrations `0001`–`0004`.
- Do not merge, rebase, or touch other worktrees.
- Commit to `feature/update-state-config`.
