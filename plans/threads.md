# Threads

One Claude Code project, **CrowdSec Manager v3**, with one thread for each row. Each thread reads its plan, works on its own branches and opens pull requests into `v3`.

| Thread | Plan | Starts when |
|---|---|---|
| 1. Clean start | [Phase 0](phase-0-clean-start.md), tasks 1 to 3 | Now |
| 2. Program and database | [1a](phase-1a-server-base.md), tasks 1 and 2 | 1 is merged |
| 3. Reaching a machine | [1a](phase-1a-server-base.md), tasks 3 and 4 | 1 is merged |
| 4. Helper: connection | [1h](phase-1h-helper.md), task 1 | 1 is merged |
| 5. CrowdSec and ban workers | [1a](phase-1a-server-base.md), tasks 5 and 6 | 2 and 3 are merged |
| 6. Helper: pairing and operations | [1h](phase-1h-helper.md), tasks 2 to 5 | 2, 3 and 4 are merged; the ban stream test waits for 5 |
| 7. Helper: install, update, break it | [1h](phase-1h-helper.md), tasks 6 to 8 | 5 and 6 are merged |
| 8. API and accounts | [1b](phase-1b-api-and-accounts.md) | 5 and 6 are merged |
| 9. First screens | [1c](phase-1c-first-feature.md) | 8 is merged |

Threads 2, 3 and 4 touch different folders, so they run at the same time. Only `go.mod` is shared: the later one merges `v3` into its branch first.

## Rules for every thread
- Read `CLAUDE.md`, its plan and the documents the plan names. Nothing else decides.
- One task, one branch `feat/<task>`, one pull request into `v3`. The failing test and the passing one are in its text.
- A fresh reviewer reads each one. For the helper, `security-reviewer` too.
- In the product, nobody merges without the owner's yes. Nobody touches `main`, `dev`, tags or releases of the product.
- In the product, every pull request goes into `v3`. At the end the owner merges `v3` into `dev`. Nothing goes into `main` (owner, 1 January 2027).
- Changes to the handover repository, such as a plan or `nightly.yml`, go by pull request into its own `main`. An agent may merge those once a fresh reviewer approves (owner, 1 January 2027).
- Keep `PROGRESS.md` in the handover repository up to date: when a pull request opens, is approved or is merged, and when something has to wait.
- If a plan is wrong, stop, say what you measured, and change the plan first.
