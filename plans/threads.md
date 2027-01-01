# Threads

One Claude Code project, **CrowdSec Manager v3**, with one thread for each row. Each thread reads its plan, works on its own branches and opens pull requests into `v3`.

| Thread | Plan | Starts when |
|---|---|---|
| 1. Clean start | [Phase 0](phase-0-clean-start.md), tasks 1 to 3 | Now |
| 2. Program and database | [1a](phase-1a-server-base.md), tasks 1 and 2 | Now |
| 3. Reaching a machine | [1a](phase-1a-server-base.md), tasks 3 and 4 | Now |
| 4. Helper: connection | [1h](phase-1h-helper.md), task 1 | Now |
| 5. CrowdSec and ban workers | [1a](phase-1a-server-base.md), tasks 5 and 6 | 2 and 3 are merged |
| 6. Helper: pairing and operations | [1h](phase-1h-helper.md), tasks 2 to 5 | 2, 3 and 4 are merged; the ban stream test waits for 5 |
| 7. Helper: install, update, break it | [1h](phase-1h-helper.md), tasks 6 to 8 | 5 and 6 are merged |
| 8. API and accounts | [1b](phase-1b-api-and-accounts.md) | 5 and 6 are merged |
| 9. First screens | [1c](phase-1c-first-feature.md) | 8 is merged |

Threads 2, 3 and 4 touch different folders, so they run at the same time. Only `go.mod` and `go.sum` are shared: the later one merges `v3` into its branch first.

They start before thread 1 is finished (1 January 2027), because the owner wants the work to go faster. They build from `v3`. None of their pull requests is ready until pull request 149, the checks, is in `v3`, the branch has merged `v3`, and `all-checks` is green. Nothing waits for the nightly test.

## Rules for every thread
- Read `CLAUDE.md`, its plan and the documents the plan names. Nothing else decides.
- One task, one branch `feat/<task>`, one pull request into `v3`. The failing test and the passing one are in its text.
- A fresh reviewer reads each one. For the helper, `security-reviewer` too.
- In the product, an agent merges into `v3` once a fresh reviewer approved and `all-checks` is green on the last commit, without asking each time (owner, 1 January 2027). Changes to sign-in, the helper, migrations, workflows and hooks still need the owner's yes.
- Push your branch often and merge each task as soon as it may. Never save up work for one big merge (owner, 1 January 2027).
- Nobody touches `main`, `dev`, tags or releases of the product.
- In the product, every pull request goes into `v3`. At the end the owner merges `v3` into `dev`. Nothing goes into `main` (owner, 1 January 2027).
- Changes to the handover repository, such as a plan or `nightly.yml`, go by pull request into its own `main`. An agent may merge those once a fresh reviewer approves (owner, 1 January 2027).
- Keep `PROGRESS.md` in the handover repository up to date: when a pull request opens, is approved or is merged, and when something has to wait.
- If a plan is wrong, stop, say what you measured, and change the plan first.
