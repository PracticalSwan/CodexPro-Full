# CodexPro Full — Agent Instructions

Applies to every AI agent working in this repository, in any client. Read [project memory](docs/agentic/PROJECT_MEMORY.md), the [development workflow](docs/agentic/DEVELOPMENT_WORKFLOW.md), the [plan index](docs/agentic/PLAN_INDEX.md), [architecture decisions](docs/agentic/DECISIONS.md) and the current plan before editing. Finish and verify one task at a time; reconcile receipts with actual target state before retrying uncertain mutations.

## Commands

- Node.js 22+ and npm 10+, engine-strict. `npm ci` for a clean install; `npm run build` compiles `dist/`.
- Suites run from `dist/`: rebuild after editing `src/` before running any suite. Focused check: `node scripts/<area>-smoke.mjs`. Full qualification: `npm run smoke`. Release gate: `npm run release:check` (guard + build + smoke + stress + audit + package smoke), exactly once per release candidate at the final HEAD, with `CODEXPRO_RETAIN_RELEASE_PACKAGE=1` to retain the artifact.
- Suites create and remove their own fixtures. Never point a suite at a real workspace or the operator's runtime.

## Safety invariants

- No Codex CLI invocation, guard bypass, force-push, history rewrite, or unauthorized destructive operation.
- Preserve user-owned changes, worktrees, profiles, credentials, preferences and processes. Never start or restart a user-owned CodexPro service. Stop a runtime only with explicit authorization for that exact runtime, via the identity-verified `codexpro stop`; if stop is not authorized, finish safe source work and defer installation.
- Advisories are nonblocking guidance. Consequential operations use the independent approval flow; hard denials name their reason and a safe next step. Never evade a refusal, self-approve, expose credentials, or create duplicate permission or execution systems.
- Access modes: Safe for restricted configured-root access, Full for expanded configured-root access, Unrestricted for deliberate opt-in to OS-accessible paths. Never silently broaden saved authority; preserve protected-resource boundaries, credential protection and resource ceilings.
- Retain the existing qualification gates and safety mechanics: bounded native Bash input, atomic Settings persistence, no remote trust mutation, no claimed arbitrary subprocess containment.
- Verify against direct source and runtime evidence. Use CodeGraph where indexed. Inspect real rendered interfaces before claiming UI behavior; DOM assertions alone never prove UI correctness. Reuse existing architecture; avoid speculative refactors or redundant tests.
- Clean only validated task-owned artifacts using the scratch workflow. Retain evidence when cleanup cannot be proven safe.

## Release governance

- Do not publish, tag or promote a release until the operator has tested and approved the corrected local installation. Promotion is `gh release edit --prerelease=false --latest=true` after operator confirmation.
- Tag only at a commit with fresh hosted CI green on that exact commit. Never move a published tag; a real defect takes a new patch version.
- Install candidates from the retained or attested tarball with `npm install -g --engine-strict`; never a folder install or repack. No npm registry publication without verified authorization.
- Preserve immutable prior release artifacts. Never republish withdrawn v0.37.1. Verify the current GitHub Latest and preserve it until the next release passes qualification and receives operator approval.

## Git and documentation

- Inspect the root, branch, status, remotes and intended diff before Git actions. Stage only intended files; check for secrets before commit or push. Documentation-only changes need document, link and diff checks, not reinstallation.
- READMEs are evergreen product overviews: no release-specific headings, pins or version-only changes. Release changes go to CHANGELOG, capabilities and flags to FEATURES, security boundaries to SECURITY, onboarding to GETTING_STARTED, recipes to usage workflows, contributor procedures and evidence to docs/agentic/ and the canonical plans. Keep English and Chinese pages aligned; verify affected links and claims; never publish private paths, credentials or runtime data.
