# Phases 2 to 6: outline

Each gets a detailed plan when the one before it ends.

## Phase 2: CrowdSec A to Z
One feature at a time, by the `go-feature-slice` and `yads-page` skills. The full list is section 4.12 of the design; the screens are in [screens.md](../docs/ui/screens.md).

| Order | Features | Why then |
|---|---|---|
| 1 | Bans, alerts, IP lookup | Used daily; everything links to an address |
| 1b | [Investigate](../docs/investigate.md), if the owner agrees with questions 8 and 9 | Part of IP lookup; nothing else waits for it |
| 2 | Home, search, reports | Need the data from 1 |
| 3 | Map | Own budget |
| 4 | Blocklists, response rules, test mode | Change what gets banned |
| 5 | Hub, [log sources](../docs/sites-and-logs.md), explain | Need safe file changes and reload. Completes the "Logs" step of adding a site |
| 6 | Notifications | Five kinds of plug-in and our own alerts |
| 7 | Bouncers, machines, console, settings check | Administration |
| 8 | Health, backups, updates, logs, terminal, people | Completes what v2 could do |
| 9 | [Assistant](../docs/assistant.md): all four services with their safeguards and tests. Suggestions first, auto after that | Needs alerts, bans and activity to exist |

**Done when** every `cscli` command has an operation and a screen, and no handler holds logic.

## Phase 3: proxies
1. Traefik with Pangolin. The old code on `main` shows the cases.
2. Caddy and CaddyUI.
3. **Try first, two days at most:** can the Nginx bouncer run well in containers we don't build, and how do NPM and Nginx UI behave after an update? The result is written in [proxies.md](../docs/proxies.md) before any code.
4. Nginx, NPMplus, NPM, Nginx UI.

**Done when** each module passes conformance and its real-container test: ban, refused, unban, allowed. What can't work says so.

## Phase 4: done early
The [helper](phase-1h-helper.md) is built right after the server base.

## Phase 5: easy install, v3 beta
First-run steps, ready-made files for all [setups](../docs/setups.md), Unraid template, system service, documentation that says first what v2 users lose. Then the API is frozen.

**Done when** each setup installs from an empty machine, and upgrades from the last test build and goes back, every night.

## Phase 6: phone app, then v3.0
Its own brainstorm and design first. It uses the same API and learns from it what each site can do.

The owner merges `v3` into `dev`; nothing goes into `main`. If the owner then makes `dev` the default branch, `nightly.yml` moves from the handover repository into the product ([why](phase-0-clean-start.md)).

**Done when** it covers what the API offers, the stores accept it, and the owner approves v3.0.

## After every phase
- Five-minute demo for the owner.
- Budgets compared with the phase before.
- What did we get wrong? Change the decision record, the skill or the check, so it can't happen again.
