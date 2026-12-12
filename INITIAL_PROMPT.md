You are implementing UPD-001 (M8 Phase U0 design gate) for nginx-guard.

1. `cd` into `../nginx-guard-update-design-gate`.
2. Read `AGENTS.md`, `docs/ROADMAP.md` (M8, UPD-001, Q1/Q4/Q5, REC-002/REC-003), `docs/ARCHITECTURE.md`, `docs/SPECIFICATION.md`, and `docs/MERGE-PRESERVATION.md`.
3. Follow `AGENT_INSTRUCTIONS.md` exactly.
4. Document the privileged apply mechanism decision: daemon authorization + root `nginx-guard-update` helper triggered by a systemd `.path` unit watching a daemon-written signed authorization marker, and a versioned install layout (`versions/<v>` + `current` symlink). Record the marker format, the `.path`/`.service` units, rejected alternatives, and the preserved security invariants.
5. Do not write application code. Do not modify unrelated documentation.
6. Commit to `feature/update-design-gate`. Do not merge, rebase, or touch other worktrees.
