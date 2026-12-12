You are implementing UPD-002 (M8 Phase U0) for nginx-guard.

1. `cd` into `../nginx-guard-update-manifest-schema`.
2. Read `AGENTS.md`, `docs/ROADMAP.md` (M8, UPD-002, REC-001, REC-014), `docs/SPECIFICATION.md`, `docs/RELEASE.md`, and `docs/MERGE-PRESERVATION.md`.
3. Follow `AGENT_INSTRUCTIONS.md` exactly.
4. Define the signed release manifest schema (fields listed in the roadmap), canonical JSON encoding, Ed25519 detached signature over canonical bytes, and public-key pinning/rotation. Add `internal/update/manifest.go` with the typed manifest and canonicalization, plus golden fixtures and a canonicalization stability test. Update `deploy/release/build.sh`/`verify.sh` only as needed to describe the manifest contract.
5. Prefer the standard library. Do not implement the checker/staging/apply pipeline.
6. Run `gofmt`, `go test ./internal/update/...`, `go vet ./...`, `go build ./...`.
7. Commit to `feature/update-manifest-schema`. Do not merge, rebase, or touch other worktrees.
