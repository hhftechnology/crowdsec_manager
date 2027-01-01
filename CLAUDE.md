# CrowdSec Manager v3

One small server that runs CrowdSec for people: many sites, many proxies, one UI. The promise is the most features on the fewest resources.

## Always
- Every feature works for one site, several sites and a site that is offline.
- Write the failing test first. Show command output as proof.
- Stream long data. Budgets in `docs/design.md` block the merge.
- Talk to CrowdSec only through `internal/crowdsec`.
- Change files only through `internal/configfile`.
- Describe the API first, then build it.

## Never
- Import HTTP, Docker or a proxy from `internal/core`.
- Import one proxy module from another.
- Report success before checking it.
- Edit generated files, YADS components or a released migration.
- Skip, retry or weaken a test. Push to `main`, `dev` or `v3`.
- Open a pull request into anything but `v3`. The owner merges `v3` into `dev` at the end. Nothing goes into `main`.
- Change an image name. They are `hhftechnology/crowdsec-manager` on Docker Hub and `ghcr.io/hhftechnology/crowdsec_manager` on GitHub.
- Put a secret in code, logs, tests or error messages.

## Ask the owner first
Releases, a larger budget, a changed decision record, and anything in sign-in, the helper, migrations, workflows or hooks.

## Where to look
| Task | Skill |
|---|---|
| Server feature | `go-feature-slice` |
| CrowdSec commands and bans | `cscli-contract` |
| A reverse proxy | `proxy-module` |
| A route, error or event | `api-contract` |
| A screen | `yads-page` and the wireframes |
| Writing a file | `config-write` |
| Another machine | `helper-protocol` |
| A release | `release-check` |

What we are doing now: `plans/CURRENT.md`. Why things are as they are: `docs/adr/`.

## Checks
`make -f checks.mk check` runs all of it. The Stop hook runs the part you changed.
