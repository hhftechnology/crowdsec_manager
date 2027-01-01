# Plans

**The owner approved [the design](../docs/design.md) on 1 January 2027.** On the same day the owner said yes to starting: **only v3, no v2 release, and the helper early.**

| Phase | Plan | Level |
|---|---|---|
| 0. Clean start | [phase-0-clean-start.md](phase-0-clean-start.md) | Ready to follow: 3 tasks. Ends with checks that block a bad change |
| 1a. Server base | [phase-1a-server-base.md](phase-1a-server-base.md) | Ready to follow: 6 tasks. Ends with a program that follows the bans of every site |
| 1h. Helper | [phase-1h-helper.md](phase-1h-helper.md) | Ready to follow: 8 tasks. Its connection is built and tested in `examples/go/helperlink` |
| 1b. API and accounts | [phase-1b-api-and-accounts.md](phase-1b-api-and-accounts.md) | Ready to follow: 5 tasks. Ends with sign-in, roles, live updates, and sites you can add |
| 1c. First feature | [phase-1c-first-feature.md](phase-1c-first-feature.md) | Ready to follow: 5 tasks. Ends with adding a site and allowlists from CrowdSec to the screen |
| 2. CrowdSec A to Z | [phase-2-to-6.md](phase-2-to-6.md) | Order, rules and proof; detailed when phase 1 is done |
| 3. Proxies | same | same |
| 5. Easy install, beta | same | same |
| 6. Phone app, v3.0 | same | own design first |

Why later phases are not detailed yet: phase 1 measures the riskiest guesses. Writing out the rest before that would be writing fiction.

Who does what, and what can run at the same time: [threads.md](threads.md).

## How a task runs
1. `lead` takes the next task and gives it to one agent.
2. The agent writes the failing test and shows it failing.
3. It builds, until the checks pass.
4. `reviewer`, and for some areas `security-reviewer`, check it. They did not write it.
5. Merge into `v3`. Update `PROGRESS.md` in the handover repository. `CURRENT.md` changes only with the phase.

A task is small enough for one sitting, names its files, and has one command that proves it.
