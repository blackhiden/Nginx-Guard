You are implementing UPD-003 (M8 Phase U0) for nginx-guard.

1. `cd` into `../nginx-guard-update-state-config`.
2. Read `AGENTS.md`, `docs/ROADMAP.md` (M8, UPD-003, REC-007, REC-008, REC-010), `docs/SPECIFICATION.md`, `docs/SCHEMA.md`, and `docs/MERGE-PRESERVATION.md`.
3. Follow `AGENT_INSTRUCTIONS.md` exactly.
4. Define the update state machine, the `update:` config section with safe defaults and strict validation, and the durable `update_state`/`update_history` schema via forward-only migration `0005_update_state`. Add repository interfaces in `internal/store/store.go` and implementations in `internal/store/sqlite/repositories.go`. Update `docs/SPECIFICATION.md` and `docs/SCHEMA.md`.
5. Do not implement the checker/staging/apply pipeline. Do not modify migrations `0001`–`0004`.
6. Run `gofmt`, `go test ./internal/config/... ./internal/store/sqlite/...`, `go vet ./...`, `go build ./...`.
7. Commit to `feature/update-state-config`. Do not merge, rebase, or touch other worktrees.
