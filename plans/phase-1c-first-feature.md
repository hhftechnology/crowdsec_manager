# Phase 1c: the first feature, end to end. Implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** allowlists work from CrowdSec to the screen, for several sites, one of them offline, inside every budget; the old allowlist code is gone.

**Architecture:** the new web app in `ui/` is built with Vite, compressed, and embedded in the program. It knows only the published API. Allowlists set the shape every later feature copies.

**Tech stack:** Node 26 for building; packages exactly as in [`examples/packages/ui/package.json`](../examples/packages/ui/package.json).

**Spec:** [design](../docs/design.md) 5 and 7.1, wireframes `#home`, `#login`, `#setup`, `#sites`, `#add`, `#manage`, `#allowlists`, [YADS rules](../docs/ui/yads-rules.md), [UX laws](../docs/ui/ux-laws.md).

**Before starting:** [1a](phase-1a-server-base.md) and [1b](phase-1b-api-and-accounts.md) are merged.

## Global constraints
- YADS components are copied unchanged. Semantic tokens only. One primary button per page. Sentence case. Undo instead of "Are you sure?".
- Every page has: loading, empty, error, no permission, site offline. Light and dark, from 360px wide, WCAG 2.2 AA.
- Targets at least 32px, 44px on phones.
- First page 180 KB of JS and CSS, gzipped. Any other page 100 KB more at most. Opening a list starts no CrowdSec command.
- The page uses one event stream, never polls, and stops at the first 401.
- Coverage: 85% of new code, 90% in `core`.

## Review focus
| Could go wrong | A person expects | Test in |
|---|---|---|
| Undo is pressed after someone else removed the entry | It says it is already gone; no error | Task 2 |
| The offline site returns after its list was deleted there | The waiting change is shown as failed with a reason, and not tried forever | Task 2 |
| The note holds `<script>`, quotes or emoji | It is shown as typed | Tasks 2, 3 |
| The manager was updated while a page was open | One reload, not a white page | Task 1 |
| "Allow my current IP" behind a tunnel | The visitor's address, or a sentence why it can't be known | Task 3 |

---

### Task 1: the app around the pages
**Files:** create `ui/` from `examples/ui` (`tv.ts`, `api-types/`, `.oxlintrc.json`, configs) and `examples/packages/ui/package.json`; `ui/src/main.tsx`, `ui/src/app/Shell.tsx`, `ui/src/app/routes.tsx`, `ui/src/lib/project.ts`, `ui/src/lib/live.ts`, `ui/src/parts/SiteSwitcher.tsx`, `ui/src/pages/session/{SignIn,Setup}.tsx`, tests beside each; `internal/httpapi/web.go`, `web_test.go`.

**Interfaces**
- Produces:
```ts
// app/routes.tsx: every page is loaded when opened
export const pages: { path: string; group: 'Overview'|'Threats'|'Protection'|'Proxy'|'Logs'|'System'; name: string; load: () => Promise<{ default: ComponentType }> }[]
// lib/live.ts: one EventSource; maps events to TanStack Query keys [kind, site]
export function useLive(): void
// parts/SiteSwitcher.tsx; the choice is in the address: /s/harbor/... or /all/...
export function useSite(): { slug: string | 'all'; name: string; online: boolean }
// lib/project.ts
export const project = { docs: string, source: string, forum: string }
```
```go
func Web(files fs.FS) http.Handler // .br and .gz made at build time; hashed files cached a year, index.html never; unknown paths give index.html, unknown /assets/* gives 404
```
- Decided: menu is YADS `SideNav`, closed state in `localStorage` key `csm-menu`, Ctrl B on a computer, a dialog with a Close button on phones. Header `Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'`. If loading a page's file fails once, the app reloads itself; a second time it shows the error state.

- [ ] **Step 1: failing tests.** Vitest: `menu closes to icons and is remembered`; `Ctrl B is ignored while typing in a field`; `phone menu: Close, Escape and choosing a page close it, and focus returns to the menu button`; `links of the project say they open in a new tab`; `a viewer sees no buttons that need more`; `401 from any call shows sign-in once, and no further call is made`; `a missing page file reloads once`. Go: `TestUnknownAssetIs404`, `TestCompressedFileIsServed`, `TestPagesAreNotCached`.
- [ ] **Step 2:** `cd ui && npm test` and `go test ./internal/httpapi` fail.
- [ ] **Step 3:** implement: wireframes `#home` (frame only), `#login`, `#setup` step 1.
- [ ] **Step 4:** both pass; `make -f checks.mk check-ui` has no finding.
- [ ] **Step 5: in a browser.** `ui/e2e/session.spec.ts`: read the code from the log, set up, sign out, sign in; at 1440 and 360px, light and dark; axe finds nothing.
- [ ] **Step 6:** commit `New web app: menu, sites, sign-in`.

### Task 1b: pages to add and manage a site
**Files:** create `ui/src/pages/sites/{SitesPage,AddPage,SiteSettingsPage}.tsx`, `ui/src/lib/site.ts`, tests beside each, `ui/e2e/sites.spec.ts`.
**Interfaces:** consumes the site routes of 1b task 5. Produces `useSite()` with `proxies`, `bouncers`, `sources`, `services`, `shield`, all from the API. **No page may hold a proxy's name in its own text**; `check-ui` gets that rule.

- [ ] **Step 1: failing tests**: `choosing another site changes bouncers, services, logs, files and menu`; `a site without a proxy has no proxy pages in the menu`; `each step shows the real result, and a failed check can't be skipped when it says so`; `leaving halfway and coming back continues at the same step`; `removing a site says what stays, and Undo brings it back`; one test per row of "What can go wrong" in sites-and-logs.md that this phase can reach.
- [ ] **Step 2:** fails. **Step 3:** implement from wireframes `#sites`, `#add`, `#manage`. The logs step lists what is found and read; changing log sources comes in phase 2. **Step 4:** passes.
- [ ] **Step 5:** in a browser, with two lab CrowdSecs: add the second, see its own data, remove it. At 360px and by keyboard only.
- [ ] **Step 6:** commit `Add and manage sites`.

### Task 2: allowlists on the server
**Files:** change `internal/core/allowlists/allowlists.go`; create `waiting.go` and tests there; `internal/store/allowlists.go`, `migrations/0003_allowlists.sql`; `internal/httpapi/allowlists.go`; `api/openapi.yaml`; `internal/core/activity/activity.go`.

**Interfaces**
- Consumes: `allowlists.List` and `ErrExists` from 1a, `crowdsec.Allowlists`, `events.Hub.Send`, `banwatch.Change`.
- Produces:

| Route | Role | Answer |
|---|---|---|
| `GET /sites/{site}/allowlists` | viewer | lists with number of entries, `synced_at` |
| `POST /sites/{site}/allowlists` `{name, about}` | operator | 201, 202 when it waits, 409 `exists` |
| `GET /sites/{site}/allowlists/{list}/entries` | viewer | entries, with `waiting` and `problem` |
| `POST /sites/{site}/allowlists/{list}/entries` | operator | 201 or 202 |
| `DELETE /sites/{site}/allowlists/{list}/entries/{value}` | operator | 204, also when it is already gone; 202 when it waits |

```go
type Change struct { Do string; List string; Entry Entry } // Do: "create", "add", "remove"
type Waiting interface {
	Keep(ctx context.Context, who string, c Change, until time.Time) error
	Next(ctx context.Context, now time.Time) (id int64, who string, c Change, ok bool, err error) // oldest first
	Done(ctx context.Context, id int64, problem string) error
}
func (s *Service) Add / Remove / Create(ctx context.Context, who string, ...) (State, error) // State: "applied", "waiting"
func (s *Service) ApplyWaiting(ctx context.Context) error // called when the site is back
```
- Decided: pages read our copy, never CrowdSec. The copy is refreshed after our own change, at start, and every 5 minutes while the page is open. A waiting change lives 30 days or until the entry's own end, whichever is first. Opposite waiting changes for the same address cancel each other. A change refused by CrowdSec is marked with its reason and not repeated.
- Migration 3 adds `allowlist(site, name, about)`, `allowlist_entry(site, list, first, last, note, ends)` and a `problem TEXT` column on `waiting_change`.

- [ ] **Step 1: failing tests**
```go
func TestOfflineAddWaitsAndIsAppliedOnce(t *testing.T) // site back, goes again, back again: CrowdSec got exactly one add
func TestAddThenUndoWhileOffline(t *testing.T)         // nothing is sent later
func TestWaitingEntryRunsOut(t *testing.T)             // ends before the site is back: never sent
func TestListDeletedMeanwhile(t *testing.T)            // problem "This allowlist no longer exists on Office", no second try
func TestRemoveTwice(t *testing.T)                     // 204 both times
func TestSameListTwoSites(t *testing.T)                // change on harbor leaves cabin as it was
func TestNoteIsData(t *testing.T)                      // `--help <script>"` is stored and returned unchanged
func TestOpeningStartsNoCommand(t *testing.T)          // 20 GETs: 0 cscli calls
func TestActivityNamesThePerson(t *testing.T)          // "Allowed 192.0.2.200", who, site, time
```
- [ ] **Step 2:** `go test -race ./internal/core/allowlists ./internal/store ./internal/httpapi` fails. **Step 3:** implement. **Step 4:** passes.
- [ ] **Step 5:** real CrowdSec: add, check that `cscli decisions list` no longer holds a ban for that address, undo. `go test -tags integration -run Allowlist ./internal/...`
- [ ] **Step 6:** commit `Allowlists: every site, also when it is offline`.

### Task 3: the allowlists page
**Files:** create `ui/src/pages/protection/AllowlistsPage.tsx`, `AllowDialog.tsx`, tests (start from `examples/ui/src/pages`), `ui/e2e/allowlists.spec.ts`.

- [ ] **Step 1: failing tests** (names are the behaviour): `loading, empty, error, offline and viewer states`; `all sites: each row names its site`; `allow on two sites: one applied, one says it waits for Office`; `Undo removes it on both`; `Undo after someone else removed it says it is already gone`; `allow my current IP fills in the address from the server`; `a private address behind a tunnel shows why and links to Visitor IPs`; `a note with <script> is shown as text`; `1,000 entries: fewer than 60 rows in the page`.
- [ ] **Step 2:** `npm test` fails. **Step 3:** implement from wireframe `#allowlists`. **Step 4:** passes, and `check-ui` is clean.
- [ ] **Step 5: the whole journey**, two lab sites, one stopped:
  1. Create "family" on both. The stopped one says it waits.
  2. "Allow my current IP" shows the visitor's address, not the proxy's.
  3. CrowdSec on the first site no longer bans it.
  4. Undo. It is gone.
  5. Allow again, start the second site. The change arrives once.
  6. As a viewer: lists, no buttons, and the API answers 403.
  7. Again at 360px, dark, keyboard only. axe finds nothing.
- [ ] **Step 6:** commit `Allowlists page`. ui-reviewer compares it with the wireframe.

### Task 4: measure every budget
**Files:** create `scripts/check-budgets.mjs`, `scripts/check-budgets.test.mjs`, `test/load/main.go` (makes 1,000,000 bans and a 3,000,000-line log); add a `budgets` job to `.github/workflows/check.yml`.

**Interfaces**
- Produces: `node scripts/check-budgets.mjs [--only name]` prints a table `name | measured | limit | ok` and exits 1 above a limit. Limits are read from the table in `docs/design.md` 7.1, so there is one place to change them.

- [ ] **Step 1: failing test:** a measured value above its limit exits 1 and names it; a budget in the table without a measurement exits 1.
- [ ] **Step 2:** implement. Memory from `/proc/<pid>/status` after 10 minutes idle (nightly) or 60 s (pull request); CrowdSec commands counted by a wrapper around `cscli`; page size from `ui/dist`.
- [ ] **Step 3:** run everything once with the load data. Write the numbers in [measurements](../docs/measurements.md).
- [ ] **Step 4: prove it blocks.** Add `import 'recharts'` on a branch: the job is red. Delete the branch.
- [ ] **Step 5:** commit `Budgets are checked on every pull request`.

## Done when
- [ ] The journey in Task 3 passes in CI on both CrowdSec versions
- [ ] Every budget is measured and met
- [ ] No old allowlist code is left
- [ ] `plans/CURRENT.md` says what we learned; the detailed plan for phase 2 is written from it

## Stop and ask the owner if
- a budget can't be met. Show the number and the two cheapest ways to meet it.
