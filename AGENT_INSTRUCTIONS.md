# Agent Instructions — UPD-011: Implement Ed25519 signature and SHA-256 verification

## Task
UPD-011 (M8 Phase U1)

## Roadmap item
`docs/ROADMAP.md` M8 → Phase U1 → UPD-011

## Objective
Verify the manifest signature and every artifact checksum before staging.

## Worktree / Branch
- Worktree: `../nginx-guard-update-signature-verify`
- Branch: `feature/update-signature-verify`

## Relevant documentation
- `AGENTS.md`
- `docs/ROADMAP.md` (M8, UPD-011, REC-001, REC-014)
- `docs/SPECIFICATION.md` §15 (manifest schema)
- `docs/MERGE-PRESERVATION.md`

## Expected files
- `internal/update/verify.go` (new)
- `internal/update/verify_test.go` (new)

## Implementation
Use `crypto/ed25519` and `crypto/sha256` from the standard library. Verify the detached signature over canonical manifest bytes with the configured public key. Verify each artifact's SHA-256 and size while streaming to the staging file. Reject unsigned, tampered, truncated, or oversized artifacts. Never log secrets or raw artifact bytes.

## Acceptance criteria
- Tampered manifests and artifacts are refused.
- Verification is streaming and bounded.
- No secret is logged.

## Testing
Tamper tests for manifest and artifact bytes; wrong-key test; truncated-stream test.

## Verification
`go test ./internal/update/...`.

## Constraints
- Do not implement the checker/staging/apply pipeline.
- Do not add a new dependency; use the standard library.
- Do not merge, rebase, or touch other worktrees.
- Commit to `feature/update-signature-verify`.
