# CrowdSec Manager: full refactor design

Status: draft for owner approval. Calls marked **(our call)** were made by the author, not stated by the owner.

## 0. Owner decisions so far

- One image for independent, Pangolin with and without tunnels; each proxy has its own code.
- First release: Traefik, Nginx, Caddy, plus NPM, NPMplus, Nginx UI and CaddyUI. Unraid and any host.
- Optional helper for anything outside Docker.
- One manager handles several CrowdSec setups (*sites*). Read from the owner quoting the recommendation back.
- The result is **v3**. The mobile app is fully refactored too, later in the order of work, and users must update it to use v3. No compatibility layer for old apps.
- Selling point: **slimmest on resources, most complete on features**. Code must be systematic and easy to maintain.
- CrowdSec is reached **only through `cscli`**, never by calling its API from outside, so the manager can't be banned.
- Any old code, package or database may be replaced for speed and low memory with huge logs and IP lists.
- Users can run all of CrowdSec from this UI and need no other CrowdSec web UI.

## 1. Intent

Rework everything, from the UI to code tidiness, so that one image manages CrowdSec in any setup, and a team of AI coding agents can keep extending it safely with strict, automated rules.

The project has real production users. It can ban IPs, edit proxy config and reach the Docker socket, so a bad change can lock people out or expose a server. Every choice below favours a working release at each step.

### Goals
0. The slimmest CrowdSec manager with the most complete features (budgets in section 7.1, coverage in section 4.12).
1. One image for every setup: independent, Pangolin with tunnels, Pangolin without tunnels.
2. A separate module per reverse proxy, each honest about what it can and can't do with CrowdSec.
3. Works on Unraid or any other host, including CrowdSec installed outside Docker or on another server.
4. A complete, documented API: every feature is available through it, ready for the future mobile app.
5. Web UI rebuilt strictly on YADS.
6. Thorough tests on the latest Go (1.27.5 at the time of writing).
7. Fully automated delivery, with one human decision: the owner approves each release.
8. A bundle of skills, hooks, agents and references for the coding team.

### Non-goals
- Designing the new mobile app here. It gets its own design once the v3 API is stable, and ships with v3.0.
- HAProxy, Apache, Envoy, Zoraxy modules in the first release. The module design must allow them.
- Kubernetes/Swarm-specific features beyond keeping the existing chart working.
- Running CrowdSec inside the manager image.

### Anti-goals (failure even if it "works")
- An upgrade to v3 that loses data or settings, or leaves a server unprotected.
- Growing heavier release by release.
- A single big rewrite branch that can't be released for months.
- The UI offering an action the user's proxy can't perform, or reporting success when nothing was applied.
- Overwriting configuration owned by another tool.

## 2. Where we start (measured at 8cdb022)

| Area | State |
|---|---|
| Go | ~24.7k lines, `go 1.23.0`; vet and race tests pass on 1.27.5; coverage 17.9% (handlers 11.7%; backup, compose, configvalidator, cron, database, messaging, middleware 0%) |
| Structure | Business logic sits in Gin handlers; 39 handler files use the concrete Docker client; 96 exec call lines; 163 container-name references; only 5 interfaces |
| Proxy coupling | Traefik named in 28 Go and 31 web files |
| API | ~129 routes; generated contract covers 27 types; no API description |
| Web | ~23.8k lines, React 18, Tailwind 3, Radix; 28 tests pass; 34 lint errors; ~170 raw palette classes, 53 `dark:`, 147 `font-medium` |
| Mobile | ~12.4k lines; all 43 test files fail to start after a clean install |
| CI | `main` builds and publishes images; runs no tests or lint |

Known defects to fix, each starting with a failing test:
- No API authentication on `main`; every origin accepted; container terminals reachable.
- 73 handlers assign a request's Docker client to a shared captured variable, a data race that can send a request to the wrong host.
- Reported in issue #139, to be confirmed against a real CrowdSec container: nonexistent `cscli parsers reload` / `profiles reload` calls, simulation mode, whitelist entries replaced, CIDRs written under `ip:`, apply pipelines continuing after failure, hub changes not reloaded.
- Config files written non-atomically.
- NATS is configured but its publisher is unused and its bridge is a stub.

## 3. Approaches considered

**How to replace the code**
- *Big rewrite, switch at the end*: clean, but unverifiable at today's coverage and unreleasable for a long time. Rejected.
- *One feature at a time, deleting old code as each lands*: **chosen**. Every file is still replaced; there is always a working release.

**How to reach CrowdSec and proxies outside Docker**
- *Direct, with an optional helper*: **picked by the owner**. Simple installs stay at one container.
- *CrowdSec's own API only*: its published description has no hub or bouncer management and only reads allowlists, so most features would be missing.
- *Helper always required*: one path, but makes every simple install harder.

## 4. Architecture

### 4.1 Layout (our call)
```
cmd/crowdsec-manager/     serve | helper | version | reset-admin
api/openapi.yaml          the API description: source of truth
internal/
  httpapi/v1/             generated server interface + thin handlers
  core/<domain>/          decisions, alerts, allowlists, hub, scenarios, profiles,
                          notifications, history, backups, schedules, health, updates
  crowdsec/               CrowdSec port: cscli runner, sync, config files
  host/                   Host port: docker | local | helper implementations
  proxy/                  module interface, registry, conformance tests
  proxy/{traefik,nginx,npm,npmplus,nginxui,caddy,caddyui}/
  setup/                  detection, setup profiles, first-run wizard
  store/                  SQLite, migrations
  configfile/             safe config writes
  auth/  events/  platform/
ui/                       new YADS web app
web/                      old web app, deleted page by page during v3 development
```
Rules enforced by lint: `core` imports no HTTP, Docker or proxy package; handlers contain no business logic; proxy modules never import one another; only `proxy/traefik` and `setup` may mention Traefik; no package-level mutable state; files over 400 lines or functions over 60 need a written reason; no interface without two implementations or a test fake; every blocking call takes a context; no ignored errors without a written reason.

### 4.2 Setup and proxy are separate choices
- **Setup:** `independent`, `pangolin-tunnel` (Gerbil present), `pangolin` (no Gerbil).
- **Proxy:** one of the modules, or `none`.

Pangolin setups use the Traefik module plus Pangolin-specific paths and health checks. Independent can use any module. Tunnels (Newt/Pangolin, Cloudflare Tunnel, Tailscale) are treated as an access path: the manager needs correct public URL, trusted-proxy and client-IP settings, and does not manage the tunnel itself **(our call)**.

Detection suggests both choices from running containers, labels and mounts; the user confirms. Explicit settings always win. Existing `INCLUDE_PANGOLIN`, `INCLUDE_GERBIL`, `TRAEFIK_*` and container-name variables keep working.

### 4.3 Sites and the Host port
A *site* is one CrowdSec with one or more proxies, each on a named host. Every v1 route, stored record, cache key and capability report is scoped by site: `/api/v1/sites/{site}/...`. A first install creates one site called `default`, and the UI hides site switching until a second exists. Old `DOCKER_HOSTS` entries import as sites.

```go
type Host interface {
    Exec(ctx context.Context, target Target, argv []string) (Result, error) // argv only, never a shell string
    ReadFile(ctx context.Context, target Target, path string) ([]byte, error)
    WriteFile(ctx context.Context, target Target, path string, data []byte, opts WriteOpts) error
    Service(ctx context.Context, target Target, action Action) error // status, reload, restart
    Logs(ctx context.Context, target Target, opts LogOpts) (io.ReadCloser, error)
}
```
Implementations: **docker** (local socket, or the existing `DOCKER_HOSTS`), **local** (same machine, no Docker), **helper** (remote). CrowdSec and the proxy may be on different hosts, which covers the split setup in #139.

All CrowdSec operations use `cscli` through the Host port. Every call goes through one typed package, checks exit status, and is tested against a real CrowdSec.

### 4.3.1 Using `cscli` efficiently
Measured on real CrowdSec v1.8.3 with 100,000 active decisions:

| Operation | Time | `cscli` peak memory | Output |
|---|---|---|---|
| List everything, `-o json` | 2.3 s | 206 MB | 20.5 MB |
| List everything, `-o raw` (CSV) | 2.3 s | 118 MB | 7.3 MB |
| Only changes, `--since 20s -o raw` | 0.09 s | 65 MB | one row |
| Any trivial command | 0.03 s | 65 MB | - |

| Our side, reading that full list | Our peak memory |
|---|---|
| Load all JSON, then parse | 54 MB |
| Stream JSON | 9 MB |
| Stream raw CSV | 6 to 8 MB |

The large cost is `cscli` producing full lists, more than Go parsing them. So the design avoids full lists first and streams second.

1. **Pages never start `cscli` reads of lists.** A sync worker per site copies CrowdSec's state into our database; every screen, filter and client reads the copy. Ten open browsers cost CrowdSec the same as one.
2. **Changes only.** Normal sync is `decisions list --since <last + overlap> -o raw` and the same for alerts, upserted by ID. Every 30 s while someone is watching, every 5 min otherwise.
3. **Deletions need a full pass**, because `--since` doesn't show them. Locally created decisions are few, so those origins are fully compared every 5 min. The large community and blocklist sets are compared at startup, every 2 h, and on request. Our own deletions apply at once, and expiry is computed locally.
4. **Raw first, JSON only where needed.** Use `-o raw` wherever it holds the fields. Use JSON for single items (`alerts inspect`) and small lists (hub, bouncers), decoded as a stream. One alert can hold thousands of decisions, so decoding goes item by item, not alert by alert.
5. **Stream end to end.** Output flows from the process through a 64 KB buffer and a reused row into batched database writes. Nothing holds a full result. Stderr and single-row sizes are capped.
6. **One queue per site.** One `cscli` at a time; user actions go ahead of syncs; identical waiting requests are merged; every call has a timeout; failures back off with jitter. Full lists never overlap.
7. **Batch changes.** Bulk bans and blocklists go through one `decisions import` on stdin, not one process per IP.
8. **Cache by cause.** Hub and config lists refresh after we change them or a cheap file timestamp changes, not on a timer.
9. **Versioned parsing.** Columns are matched by header name, and captured outputs are tested per CrowdSec version. Commands that ignore `-o json`, such as `simulation status`, read its config file instead.

The full comparison briefly needs about 120 MB for `cscli` on the CrowdSec side with 100k decisions. The manager checks the container's memory limit first and, if it's tight, runs it less often and says so. `cscli` itself talks to CrowdSec locally with its own credentials; the manager opens no connection to that API. It must run where CrowdSec's API server runs, which the wizard verifies.

**The user's own IP must not be banned either.** When the UI sits behind a protected proxy, CrowdSec counts its requests too: its `http-probing` scenario triggers on about 10 distinct 400/403/404 paths and `http-crawl-non_statics` on about 40 distinct pages in quick succession. So pages load with few requests, use one live stream, never probe for missing things with 404s, and stop on the first 401 instead of retrying. A container test browses every page behind each proxy and fails if CrowdSec raises an alert.

### 4.4 The optional helper
- The same binary and image, run as `crowdsec-manager helper`; also published as static Linux amd64/arm64 binaries with a systemd unit.
- It connects **out** to the manager over a secure WebSocket, so it works behind NAT, tunnels and reverse proxies.
- Pairing: the UI shows a single-use code valid for 10 minutes. Both sides exchange Ed25519 keys and then authenticate each connection by signed challenge. TLS is required unless the user explicitly allows a private address.
- It runs `cscli` locally on its machine and streams compact rows back.
- It accepts a fixed list of typed operations on services and paths named in its own local config. No arbitrary commands. Terminal access is a separate opt-in on the helper.
- Revoking a helper in the UI ends its session immediately. Versions are negotiated; a helper one minor version behind still works.

### 4.5 Proxy modules
```go
type Module interface {
    ID() string
    Detect(ctx context.Context, env Environment) (Detection, error)
    Capabilities(ctx context.Context) (Capabilities, error)
    Health(ctx context.Context) (Report, error)
}
// Optional abilities, each its own small interface:
// BouncerSetup, Captcha, AppSec, TrustedIPs, AccessLogs, ConfigEditor, Reloader
```
Each capability is `supported`, `needs_setup` (with steps) or `unsupported` (with a reason). The API and UI are driven only by this report. Implementing an interface and reporting it must agree; conformance tests check that.

| Module | How it integrates | Known limits |
|---|---|---|
| traefik | Community bouncer plugin; dynamic config; JSON access log | Today's behaviour, moved and fixed |
| nginx | CrowdSec's Lua bouncer: ban, captcha, WAF | Documented as a Linux package; container install needs a spike |
| npm | Only writes its documented folder `/data/nginx/custom/` | No CrowdSec support in its docs; needs the same spike |
| npmplus | Built-in CrowdSec: `crowdsec/crowdsec.conf` (`ENABLED`, `API_KEY`), documented acquisition and WAF | WAF blocks bodies over 10 MiB by default; needs host networking |
| nginxui | Nginx module behaviour; tests config and reloads after writes | No CrowdSec support in its docs |
| caddy | `caddy-crowdsec-bouncer` through Caddy's admin API with ETag checks: ban, WAF | No captcha; needs a Caddy build containing the module |
| caddyui | Its Caddy image ships the bouncer. Manager creates the key, guides the user through CaddyUI's own settings, and verifies through Caddy's admin API | Captcha not documented; its API doesn't set per-route CrowdSec options, so these stay in CaddyUI |
| none | Shared features only | Proxy pages hidden |

**Spike (time-boxed, before the nginx and npm modules):** can a stock container get the bouncer through documented mounts, surviving an image update? If yes, automate it. If no, ship detection, logs and bans that need no proxy changes where available, mark captcha and WAF `needs_setup` with instructions, and never swap the user's image silently.

### 4.6 Safe config writes
Every config change, in every module: lock → read → check it hasn't changed since the user saw it → back up → write → validate with the tool's own checker → reload → confirm health → roll back on any failure and say so. Writes are atomic by rename; where a single file is bind-mounted and rename is impossible, write in place after the backup. Read-only mounts are detected before the first write. Pipelines stop at the first failed step. YAML edits preserve comments and unknown keys. A module writes only files it owns, documented extension points, or the tool's own API.

### 4.7 API
- OpenAPI 3 in `api/openapi.yaml`, served at `/api/v1`. Go server code and TypeScript types are generated from it, replacing the current contract generator.
- `GET /api/v1/system/capabilities` returns setup, proxy, hosts, features and per-feature state. Clients need no proxy-specific knowledge.
- One error format with a stable code, message, and optional fix. Cursor pagination. Idempotency keys on changes. Slow work returns an operation ID, with progress over events or polling.
- The web UI uses only the published API.
- CI checks: every route is described; every response matches; no breaking change to v1; every UI feature maps to an API operation.
- Old `/api` routes are not carried into v3. They exist only on development builds while old pages still need them, and are gone before v3.0.

### 4.8 Authentication and upgrades
The existing login work (`security/api-auth`, included in `fix/release-bundle`) is the base, but it has two blockers as written: the server refuses to start without `API_TOKEN`, and the installed mobile apps can't send a token. Changes:
1. **v3 always starts.** On first start the server prints a one-time setup code to the log; the wizard uses it to create the admin. `reset-admin` issues a new code. An existing `API_TOKEN` keeps working as an admin device token. Until login, only `/health`, setup and login are open.
2. **Browser sessions** use a random session ID, not the token itself, and expire.
3. **Old mobile apps** stay on v2.x servers. Against v3 they get a clear "update the app" response.
4. Accounts with three roles (viewer, operator, admin), optional two-factor login, passkeys and OIDC; named, revocable tokens per device. Needed to replace other UIs. Accounts are the only heavy addition and stay in one package.
5. Terminal: off on new installs, unchanged on upgrades, always admin-only.
6. Sample compose files stop publishing port 8080 to all interfaces (#132).

### 4.9 Data
**Database: SQLite with the C driver (our call, from measurement).** One million IPs plus three million log lines, under a 40 MB Go memory setting:

| | Peak memory | 1M IPs in | 3M log lines rolled up | IP lookup | Program size |
|---|---|---|---|---|---|
| SQLite, C driver | 27 MB | 4.3 s | 6.2 s | 9 µs | 3.9 MB |
| SQLite, pure Go | 43 MB | 4.9 s | 7.0 s | 11 µs | 6.8 MB |
| DuckDB, 64 MB limit | over 107 MB | 1.3 s | did not finish in 100 s* | - | 80 MB |

*Row-by-row writes, which don't suit DuckDB; its program size and memory rule it out regardless.

Synthetic data, one run each; the phase 1 slice repeats this with real logs. New schema: IPs as 4 or 16 bytes, repeated text stored once, strict tables, 8 MB page cache, one writer, readers in parallel.

**Huge logs:** each log is read once, as a stream, resuming from a saved position. Raw lines stay in the original file and are never copied to the database. We store per-minute counts by IP, status, host and route, rolled up to hours and days, with top lists bounded so an attack can't grow them without limit. Searching raw lines scans the file on demand with a time range and a stop limit.

**Upgrade:** old v2 databases are imported once into the new schema; the old files are kept untouched.

Versioned, forward-only migrations with an automatic backup first. Tests upgrade real v2.4.1 databases and the last independent release's database. Rollback means restoring that backup with the previous image, and is tested.

### 4.10 Existing features that change shape (our calls)
- **Updates.** Always show available updates. Applying them stays available only where the manager has been given the compose file, as today, through an explicit, backed-up recreate operation. On Unraid, Portainer or package installs it explains how to update there.
- **Backups.** Archives from v2.x must still restore. New archives carry a manifest naming the site, hosts, tools and files; they include the manager's data, CrowdSec config and proxy files the manager may write. Restoring shows what will change first and never writes files owned by another tool.

### 4.11 v2.x while v3 is built (our call)
`main`'s open API is a live risk, so it can't wait for v3. v2.5 is a small maintenance release from `release/2.x`: security fixes, dependency updates and confirmed bug fixes. Login is available through `API_TOKEN`, but without a token the server still starts, warns loudly in the log and UI, and disables the terminal. That keeps upgrades and the current mobile app working. Sample files stop publishing port 8080 publicly. Login is mandatory in v3.

### 4.12 CrowdSec coverage: A to Z
Rule: if `cscli` can do it, the UI and API can too. A coverage list generated from `cscli --help` for each supported version maps every command to an API operation and a screen; CI fails on an unmapped command. Developer-only commands (`hubtest`, `completion`) are listed as deliberate exclusions.

| Area | Must cover |
|---|---|
| Alerts | search, inspect, delete, explain why it fired |
| Decisions | list, add, delete, bulk, import/export, history, durations, ban/captcha/throttle |
| Allowlists | create, add with expiry, remove, inspect, delete, check an IP |
| Blocklists | local lists by file, paste or URL on a schedule; see which lists are active; CrowdSec catalogue state through the Console link |
| Notifications | every shipped plugin: HTTP, email, Slack, Splunk, Sentinel, file; ready-made HTTP presets (Discord, Telegram, ntfy, Gotify); test, re-send, routing in profiles |
| Hub | collections, parsers, scenarios, postoverflows, contexts, AppSec configs and rules: browse, install, upgrade, remove, custom items |
| WAF (AppSec) | status, rules, configs, per-proxy setup, metrics |
| Access | bouncers and machines: add, remove, validate, prune, stale detection |
| Configuration | acquisition, profiles, simulation, central API, console enrolment and options, context, config check and restore |
| Insight | metrics, log-line explain, support bundle, health, version and updates |

**Against crowdsec-web-ui** (the popular AGPL project): matched on its documented features for alerts, decisions, IP lookup with CTI key, exports, multi-instance, notifications, roles, two-factor login, OIDC, languages and themes. We match behaviour and copy none of its code. Telegram bot and Home Assistant/MQTT come after v3.0 **(our call)**.

**Honest limit.** Some features exist only in CrowdSec's hosted Console, most behind paid plans: its blocklist catalogue, custom and centralised lists, remediation sync, threat forecast, surge detection. We can't recreate those locally. Users with a plan and a Service API key can manage what that API exposes from our UI, as an optional module after v3.0 **(our call)**. Our marketing says "replaces other self-hosted CrowdSec UIs", not "replaces the Console".

### 4.13 Removed
NATS settings are ignored with a warning, then deleted, since they do nothing today **(our call)**. Logging moves to the standard library's `slog`.

### 4.14 Technology (our calls)
New where it measurably helps, standard library first:
- **HTTP:** the standard `net/http` router replaces Gin and its plugins; supported by the API generator.
- **Docker:** a small client for the few calls we use, over the socket, replaces the full Docker SDK and its dependency tree, if the phase 1 slice confirms the saving.
- **Live updates:** server-sent events replace timers; WebSocket only for terminals and the helper.
- **Go 1.27:** profile-guided builds, `GOMEMLIMIT` set from the container limit, iterators for streaming. The new JSON package is still experimental in 1.27, so we don't depend on it.
- **Web:** lists of any length render only visible rows; filtering and sorting run in the database.
- Today's program includes 57 modules. The target is under 20, tracked in CI.

## 5. Web UI on YADS

- YADS is Yet Another Design System: https://yet-ds.com, agent rules at https://yet-ds.com/docs/agents, index at https://yet-ds.com/llms.txt, registry `@yads` = `https://yet-ds.com/r/{name}.json`. Its licence is confirmed and its notice kept before any component is copied in.
- New app in `ui/`: React 19, TypeScript strict, Tailwind 4, Base UI, YADS through the shadcn registry, TanStack Query, generated API types.
- It is served at `/`. Pages not yet rebuilt open in the old app under `/legacy`, so the two styling systems never mix. Each finished page deletes its old version.
- YADS rules, enforced: semantic colour tokens only; no palette classes, `text-white` or hex; no `dark:` for colour; role-based radius; only `font-normal|semibold|bold`; `text-base` for body; `lucide-react` icons; `styles/theme.css` never edited by hand; use a YADS component before writing one; read its docs page before first use; don't restyle a component for one screen.
- YADS publishes no linter, so we write ESLint rules and a CSS check for these. **No exceptions list**: the new app starts at zero violations and stays there.
- YADS components are copied in unmodified. CI compares them with the recorded registry version; updates are their own pull request.
- Charts use YADS data-viz components. The world map and terminal have no YADS equivalent; they are wrapped in one place and coloured by tokens.
- Every page covers loading, empty, error, unsupported and needs-setup states, in light and dark, from 360px wide, to WCAG 2.2 AA.
- Navigation is grouped by task: Overview, Threats, Protection, Proxy, Logs, System. Exact screens are designed per page with the `yads-design` skill and shown to the owner when the shell is built.

## 6. Easy installation

- **Minimum:** one container, one data volume, and the Docker socket (or a helper). Everything else is detected or set in the wizard, stored in the database, and overridable by environment.
- **Wizard:** login → detect → confirm setup and proxy → test the CrowdSec connection → connect the bouncer → summary of what works and what needs setup.
- **Ready-made files**, generated from one template and tested in CI: independent; Pangolin with and without tunnels; each proxy; Unraid template XML; systemd helper.
- Images for amd64 and arm64. `PUID`/`PGID` supported; runs without root where the socket's group allows it. Docs cover using a restricted Docker socket proxy.
- The `:independent` tag becomes an alias of the unified image in phase 5, with an upgrade test. Until then its branch gets one security release in phase 0 (login, origin checks, dependency fixes) and no new features **(our call)**.

## 7. Testing

| Layer | What | When |
|---|---|---|
| Unit | Table tests, standard `testing`, `synctest` for time and concurrency; always with `-race` | every change |
| Fuzz | `cscli`, log, YAML and config parsers | short on PRs, long nightly |
| Golden | Captured real `cscli` output per supported CrowdSec version | every change |
| Contract | API responses against `openapi.yaml`; `cscli` coverage list | every change |
| Fake Docker engine | Errors, timeouts, read-only mounts, concurrent hosts | every change |
| Real containers | CrowdSec plus each proxy: a banned IP is refused, then allowed after unban | affected modules on PRs, all nightly and before release |
| UI | Vitest, Playwright, axe, visual comparison light/dark | every UI change |
| Install and upgrade | Every ready-made file starts; v2.4.1 and independent upgrade and roll back | nightly and before release |
| Security | `govulncheck`, image scan, every non-public route refuses anonymous calls | every change |

**Coverage floors:** 90% in `core`, `configfile`, `auth` and `crowdsec`; 80% in proxy and host packages; 85% overall for new code. Old packages may only go up until deleted. Generated code is excluded.

### 7.1 Resource budgets
Measured today: 26 MB memory when idle (no Docker or CrowdSec attached, so a floor, not a typical figure); server program 27 MB, 18 MB if stripped; v2.4.1 image 22.6 MB compressed for amd64; about 264 KB gzipped of JS and CSS linked from the first page, including the terminal code. The dashboard alone runs nine timed refreshes. The server is already light; the web app and unnecessary refreshing are where most can be saved.

| Budget for v3 (our call, confirmed by the phase 1 slice) | Limit |
|---|---|
| Memory when idle, one site | 30 MB |
| Memory with 1M stored IPs, full sync running and the dashboard open | 60 MB |
| CrowdSec commands started, nobody watching | 40 per hour per site |
| CrowdSec commands started by opening or reading any list page | 0 |
| Any list page from 1M IPs, server time | under 50 ms |
| CPU when idle | under 0.5% of one core |
| Server program, stripped | 25 MB |
| Image, compressed | 25 MB |
| First page, JS and CSS, gzipped | 150 KB |
| Any other page's extra download | 100 KB (map and terminal 120 KB) |
| Helper memory when idle | 15 MB |

CI measures these on every pull request and fails above the limit; raising one needs the owner's approval. How we stay inside them: no polling when nobody is watching; one shared reader per log or stream; results streamed and paged, never loaded whole; bounded caches; indexed SQLite with retention; web files embedded and pre-compressed; charts, map and terminal loaded only when opened; languages loaded one at a time. A new dependency needs a stated reason and its size cost in the pull request.

**Supported versions (our call):** the current and previous minor release of CrowdSec; the current major of each proxy. Images are pinned by digest and updated by automated pull requests.

A test is never skipped or weakened to get a pass. Known bugs get failing tests before fixes, so broken behaviour isn't recorded as correct.

## 8. Automation

- Flow: short branch → pull request into `dev` → all checks pass and an independent agent review → automatic merge → test image from `dev`.
- **Release:** automation prepares the version, changelog and full test report and opens `dev` → `main`. **The owner approves.** Publishing, signing, SBOM, tags and notes then run on their own.
- A failed post-publish check stops promotion to `latest` and alerts the owner; the previous digest stays current.
- Changes to auth, the helper protocol, migrations, workflows or hooks also need the owner's approval before merging **(our call)**.
- Tools run at pinned versions, actions pinned by commit, workflow permissions minimal.
- Owner setup needed once: branch protection, auto-merge, and a protected `release` environment.

## 9. The coding team bundle

Lives in the repository, so every clone and cloud session gets it.

```
CLAUDE.md                     short rules + where to look
.claude/settings.json         hooks and permissions
.claude/agents/
.claude/skills/
.claude/hooks/
docs/engineering/             references
```

**Agents**

| Agent | Job | May edit |
|---|---|---|
| lead | Splits approved plans into tasks, sequences them | plans only |
| go-dev | Core, API, store | `internal`, `api`, `cmd` |
| proxy-dev | One proxy module at a time | `internal/proxy/<name>` |
| ui-dev | YADS pages | `ui` |
| test-engineer | Fixtures, container tests, failure cases | tests |
| reviewer | Independent review against the spec | nothing |
| security-reviewer | Auth, helper, file and exec changes | nothing |
| release-manager | Release candidate and report | changelog, version |

**Project skills:** `go-feature-slice`, `cscli-contract`, `proxy-module`, `api-contract`, `yads-page`, `config-write`, `helper-protocol`, `release-check`. Plus YADS's own `yads-design`. Each has a trigger, steps, a worked example from this repo and a done-check.

**Installed skills we reuse:** `superpowers` (writing-plans, test-driven-development, systematic-debugging, subagent-driven-development, verification-before-completion) and `ecc` (golang-patterns, golang-testing, api-design, security-review, e2e-testing). Project skills must work without them, since not every machine has these plugins.

**Hooks**

| Event | Hook | Effect |
|---|---|---|
| SessionStart | `setup` | Check tool versions, install pinned tools, show current phase |
| PreToolUse (edit) | `guard-generated` | Block edits to generated code, `theme.css`, copied YADS components |
| PreToolUse (edit) | `guard-yads` | Block forbidden classes and colours in `ui/` |
| PreToolUse (shell) | `guard-git` | Block pushes to `main`/`dev`, force pushes, `--no-verify` |
| PostToolUse (edit) | `check-go` | Format, vet and lint the changed package |
| PostToolUse (edit) | `check-ui` | Type-check and lint the changed file |
| Stop | `gate` | Refuse to finish while checks for changed areas fail; gives up after 3 tries and reports |

Hooks are small scripts with their own tests. They call the same `make` targets as CI, and CI repeats every check, because local hooks can be bypassed.

**References:** architecture and import rules; decision records; API guide; CrowdSec behaviour and captured outputs; one page per proxy; YADS rules; testing guide; supported versions; security model; release guide; glossary.

## 10. Order of work

Each phase gets its own detailed plan and ends with a releasable product.

| # | Phase | Done when |
|---|---|---|
| 0 | **Safe baseline (v2.5).** Combine pending fix branches; 4.11; data race and confirmed #139 bugs; CI checks including budgets; first version of the bundle | v2.4.1 upgrades without edits; CI blocks bad changes; v2.x maintenance branch exists |
| 1 | **Foundations.** New layout, sites, Host and CrowdSec ports, safe writes, API description, accounts, migrations; `ui/` shell. Proven on allowlists end to end | That feature runs wholly on the new path, inside every budget; its old code is gone |
| 2 | **CrowdSec A to Z.** Every row in 4.12, one at a time | Coverage list has no gaps; no logic left in old handlers |
| 3 | **Proxies.** Traefik and Pangolin; Caddy and CaddyUI; spike; Nginx, NPM, NPMplus, Nginx UI | Every module passes conformance and real-container tests |
| 4 | **Helper.** Local host support, pairing, remote operations | Full feature tests pass with CrowdSec outside Docker and on a second host |
| 5 | **Easy install (v3 beta).** Wizard, templates, Unraid, independent merge, docs; delete `web/` and the old API | Install and v2-to-v3 upgrade tests pass; zero YADS violations; API frozen |
| 6 | **New mobile app, then v3.0.** One app replacing both store apps, on the same API; own design first | App covers every feature its API reports; approved in the stores; owner approves v3.0 |
| Later | HAProxy, Apache and others; Console Service API module; Telegram bot, MQTT | separate designs |

Test builds (`v3-alpha`, `v3-beta`) are published from `dev` throughout.

**Contributor fixes (#139):** invite the contributor to open the pull requests as proposed, starting with the data race and fake Docker engine. Their commits and credit are kept. Only the bug fixes are in scope for phase 0. Per-service hosts and TLS wait for the Host port (phases 1 and 4), so we don't create settings we then replace; the contributor is told so **(our call)**. Nothing is posted until the owner agrees. If there's no answer within 7 days of asking, we write the fixes ourselves.

## 11. Risks

| Risk | Response |
|---|---|
| Users locked out by login | Setup code in the log, `reset-admin`, tested upgrade |
| "Most features" and "slimmest" pull apart | Budgets block merges; heavy parts load on demand or are optional |
| v3.0 waits on app store review | Beta is usable on the web; submit the app during beta |
| Nginx/NPM can't take the bouncer cleanly | Early spike; honest `needs_setup`; release doesn't depend on it |
| `cscli` needs much memory for huge lists | Changes-only sync, rare full passes, memory check first |
| CrowdSec output changes | One typed package, captured outputs, nightly run against new versions |
| YADS changes or disappears | Code is copied in and versioned |
| Helper becomes an attack route | Typed operations, local allowlist, pairing, security review |
| Old app and new app side by side | Separate builds, no shared styles, deleted page by page |
| Agents pass checks but miss the point | Independent reviewer, real-container tests, owner approves releases |

## 12. Left to the builders
Package-level design within the rules above, library versions, database schema details, exact screen layouts, CI job split, and test container tooling.
