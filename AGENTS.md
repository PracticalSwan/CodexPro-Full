# CodexPro Full — Agent Instructions

Applies throughout this repository.

## Work

- Read [project memory](docs/agentic/PROJECT_MEMORY.md), [development workflow](docs/agentic/DEVELOPMENT_WORKFLOW.md), [plan index](docs/agentic/PLAN_INDEX.md) and the applicable plan. Verify workspace, Git state, concurrent work and runtime ownership before editing.
- Follow the [current safety modernization plan](docs/superpowers/plans/2026-12-16-safety-modernization-v0380.md) and the applicable batch; retain the [access-mode corrective plan](docs/superpowers/plans/2026-12-10-access-modes-v0370.md) for prior architecture and release requirements. Finish and verify one task at a time. Reconcile receipts and actual target state before retrying uncertain mutations.
- Keep routine authorized work low-friction: ordinary operations proceed, advisories are nonblocking, consequential operations use the existing independent approval flow, and hard denials identify their reason and safe next step. Continue independent authorized work while review is pending. Correct demonstrated false positives; do not evade a tool refusal, self-approve, expose credentials, or create duplicate permission/execution systems.
- Use Safe for restricted configured-root access, Full for expanded configured-root access, and design Unrestricted for deliberate local opt-in to OS-accessible filesystem paths without a separate host-scope picker. Preserve independent authorization, credential protection, destructive-operation safeguards, resource ceilings, existing Full profiles and independent absolute project roots; never silently broaden saved authority. See the canonical plan for migration and implementation requirements.
- Restore light Settings defaults, inspect real rendered interfaces and interactions, and simplify confirmed unnecessary complexity. Reuse existing architecture; avoid speculative refactors or redundant tests. Do not claim UI correctness based on DOM assertions alone.
- Node.js 22+ is mandatory. Retain engine-strict checks, bounded native Bash input, atomic Settings persistence and the existing qualification gates. Follow [safety maintenance](docs/superpowers/plans/2026-12-08-safety-hooks-maintenance.md) and [architecture decisions](docs/agentic/DECISIONS.md). Do not expose remote trust mutation or claim arbitrary subprocess containment.
- Preserve user-owned changes, worktrees, profiles, credentials, preferences and processes. No Codex CLI, guard bypass, force-push, history rewrite or unauthorized destructive operation. Use CodeGraph where indexed; verify against direct source and runtime evidence. Clean only validated task-owned artifacts using the existing scratch workflow.

## Documentation

Keep instructions concise; record detailed requirements, decisions and evidence in the canonical plans and project memory. README files are evergreen product overviews, not release announcements; no release-specific headings, pinned assets or version-only changes. Put release changes in CHANGELOG, capabilities and flags in FEATURES, security boundaries in SECURITY, onboarding in GETTING_STARTED, recipes in usage workflows, and contributor procedures in internal records. Align English/Chinese FAQ and website content; never publish private paths, credentials or runtime data. Verify affected links and claims.

## Integration and lifecycle

Apply the [development workflow](docs/agentic/DEVELOPMENT_WORKFLOW.md). Run focused checks per task and cumulative qualification once against the coherent final candidate; review the diff, stage only intended files and check secrets before authorized commit/push. Documentation-only changes need document/link/diff checks, not reinstall.

Do not publish, tag or promote another release until the operator has tested and approved the corrected local installation. Preserve immutable prior release artifacts; do not republish withdrawn v0.37.1. Verify the current GitHub Latest and preserve it until the next release passes qualification and receives operator approval. Never start or restart a user-owned CodexPro service. Stop only with explicit authorization for the exact runtime; inspect all profiles and ownership before replacement. If stop is not authorized, finish safe source work and defer installation. No npm publication without verified authorization.
