You are implementing UPD-011 (M8 Phase U1) for nginx-guard.

1. `cd` into `../nginx-guard-update-signature-verify`.
2. Read `AGENTS.md`, `docs/ROADMAP.md` (M8, UPD-011, REC-001, REC-014), `docs/SPECIFICATION.md` §15, and `docs/MERGE-PRESERVATION.md`.
3. Follow `AGENT_INSTRUCTIONS.md` exactly.
4. Add `internal/update/verify.go` with streaming Ed25519 manifest-signature verification and SHA-256/size artifact verification (bounded, no secrets logged), plus `internal/update/verify_test.go` covering tampered manifest, tampered artifact, wrong key, truncated stream, and oversized artifact.
5. Use only the standard library. Do not implement the checker/staging/apply pipeline.
6. Run `gofmt`, `go test ./internal/update/...`, `go vet ./...`, `go build ./...`.
7. Commit to `feature/update-signature-verify`. Do not merge, rebase, or touch other worktrees.
