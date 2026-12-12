# Agent Instructions — UPD-001: Decide and document the privileged apply mechanism

## Task
UPD-001 (M8 Phase U0 design gate)

## Roadmap item
`docs/ROADMAP.md` M8 → Phase U0 → UPD-001

## Objective
Resolve Q1 (apply authority), Q4 (apply trigger), and Q5 (install layout) and record the decision before any privileged code is written.

## Worktree / Branch
- Worktree: `../nginx-guard-update-design-gate`
- Branch: `feature/update-design-gate`

## Relevant documentation
- `AGENTS.md`
- `docs/ROADMAP.md` (M8, UPD-001, Q1/Q4/Q5, REC-002/REC-003)
- `docs/ARCHITECTURE.md`
- `docs/SPECIFICATION.md`
- `docs/MERGE-PRESERVATION.md`

## Expected files
- `docs/ARCHITECTURE.md`
- `docs/SPECIFICATION.md`
- `docs/MERGE-PRESERVATION.md`
- `docs/ROADMAP.md`

## Implementation
Document the trust boundary between the daemon (authorization) and the root helper (execution), the authorization marker format, the systemd `.path`/`.service` units, and the versioned install layout. Record rejected alternatives and trade-offs.

## Acceptance criteria
- The decision is documented.
- Alternatives and trade-offs are recorded.
- Security invariants (daemon-only privilege, no arbitrary shell, no WebUI root) are explicitly preserved.

## Testing
Documentation review only.

## Verification
`git diff -- docs/ARCHITECTURE.md docs/SPECIFICATION.md docs/MERGE-PRESERVATION.md docs/ROADMAP.md` shows the decision.

## Constraints
- Do not write application code.
- Do not modify unrelated documentation.
- Do not merge, rebase, or touch other worktrees.
- Commit to `feature/update-design-gate`.
