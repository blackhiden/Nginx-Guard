You are implementing UPD-012 (M8 Phase U1) for nginx-guard.

1. `cd` into `../nginx-guard-update-bundle-validation`.
2. Read `AGENTS.md`, `docs/ROADMAP.md` (M8, UPD-012, REC-010), `docs/SPECIFICATION.md` §15, `docs/RELEASE.md`, and `docs/MERGE-PRESERVATION.md`.
3. Follow `AGENT_INSTRUCTIONS.md` exactly.
4. Add `internal/update/bundle.go` with typed, allowlisted bundle-layout validation: reject absolute paths, `..`, symlinks, hardlinks, device files, and unexpected entries; require the three binaries, `web/index.html`, the systemd units, the tmpfiles file, and the configuration templates; enforce a total bundle cap and a per-file cap; check available disk space. Add `internal/update/bundle_test.go` with malicious-archive and disk-space fixtures.
5. Use only the standard library (`archive/tar`, `compress/gzip`, `io/fs`). Do not implement the checker/staging/apply pipeline.
6. Run `gofmt`, `go test ./internal/update/...`, `go vet ./...`, `go build ./...`.
7. Commit to `feature/update-bundle-validation`. Do not merge, rebase, or touch other worktrees.
