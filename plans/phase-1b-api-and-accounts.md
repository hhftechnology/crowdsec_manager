# Phase 1b: API and accounts. Implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** people and programs can sign in and use the new API safely, with live updates, and files can be changed without risk.

**Architecture:** `api/openapi.yaml` is written first; server code and types are generated. One gate checks sign-in and role for every route. Live updates are one event stream.

**Tech stack:** as 1a, plus `oapi-codegen` 2.9.0 (tool), `oapi-codegen/runtime` 1.11.0, `golang.org/x/crypto` 0.62.0.

**Spec:** [design](../docs/design.md) 4.6 to 4.8, [api](../docs/api.md), [security](../docs/security.md), decisions [0007](../docs/adr/0007-api-first.md), [0013](../docs/adr/0013-safe-writes.md), [0014](../docs/adr/0014-accounts.md).

**Before starting:** [1a](phase-1a-server-base.md) and [the helper](phase-1h-helper.md) are merged. Passkeys, two-step codes and company sign-in come in phase 2 with "People"; the tables here leave room for them.

## Global constraints
- Go 1.27.5; packages only from [packages.md](../docs/packages.md).
- Every route is described, names its role with `x-role`, and has the error shape `code`, `message`, `fix`.
- Sign-in is always on. Before the first admin exists, only `/health`, `/api/v1/session` and `/api/v1/setup` answer without one.
- Roles are ordered: viewer, operator, admin.
- No secret in an answer, a log line, a test name or an error.
- Lists: `cursor`, `limit` up to 200.
- Changes to sign-in need the owner's approval before merging.
- Coverage: 90% in `auth` and `configfile`, 85% elsewhere.

## Review focus
| Could go wrong | A person expects | Test in |
|---|---|---|
| The server restarts before the first admin is made | A new code is in the log; the old one is dead | Task 2 |
| Many people sign in at the same moment | It gets slower, memory stays flat | Task 2 |
| Two proxies in front, or a forged `X-Forwarded-For` | The slow-down hits the real visitor, never everyone | Task 2 |
| A laptop sleeps for a day with the page open | It catches up or reloads once; it does not show old data as new | Task 3 |
| CrowdSec accepts a file but dies a second later | The old file is back and protection runs | Task 4 |

---

### Task 1: generated API and the one gate
**Files:** create `api/openapi.yaml` (from `examples/api`, without `/assistant/*` and `/investigations*`), `tools/go.mod`, `internal/httpapi/v1/generate.go`, `internal/httpapi/v1/api.gen.go` (generated), `internal/httpapi/gate.go`, `problem.go`, `system.go`, `api_test.go`. Later tasks add their routes to the same description.

**Interfaces**
- Consumes: `store.Sites`, `banwatch.State`.
- Produces:
```go
type Role int // Viewer = 1, Operator, Admin
type Person struct { ID int64; Name string; Role Role }
type Who func(*http.Request) (Person, bool)
type Problem struct { Code, Message, Fix string } // as in examples/go/httpapi
func New(s v1.StrictServerInterface, who Who, log *slog.Logger) (http.Handler, error) // error if a route has no x-role
func Fail(status int, p Problem) error // returned by handlers; anything else becomes 502 crowdsec_failed
```
- Decided: generator options `types, std-http-server, strict-server, embedded-spec`. `New` reads `x-role` for every operation from the embedded description and refuses to start if one is missing. Body limit 1 MB. A state-changing request with a session cookie needs an `Origin` equal to the host, else 403 `wrong_origin`.

- [ ] **Step 1: failing tests**
```go
func TestEveryRouteWithEveryRole(t *testing.T) // walks the description: no sign-in 401; role below x-role 403; role at x-role neither
func TestRouteWithoutRole(t *testing.T)        // New returns an error that names the operationId
func TestForeignOrigin(t *testing.T)           // cookie and Origin https://evil.example: 403; token and no Origin: allowed
func TestUnknownRoute(t *testing.T)            // 404 no_such_route, after sign-in only; 401 before
func TestInnerErrorsStayInside(t *testing.T)   // handler fails with "secret-path": 502, body does not contain it, log does
func TestCapabilitiesNameOfflineSite(t *testing.T) // office offline: online=false, other sites complete
```
- [ ] **Step 2:** `go test ./internal/httpapi` fails. **Step 3:** `go generate ./internal/httpapi/...`, then implement `getVersion` and `getCapabilities`. **Step 4:** passes.
- [ ] **Step 5: the description can't drift.** Change one field name in `api/openapi.yaml`, run `make -f checks.mk check-api`: it must fail with `commit the generated files`. Undo.
- [ ] **Step 6:** commit `API from its description, one gate for all routes`.

### Task 2: accounts
**Files:** create `internal/auth/password.go`, `session.go`, `setup.go`, `limit.go`, `address.go` and a test for each; `internal/store/people.go`; `internal/store/migrations/0002_people.sql`; `internal/httpapi/session.go`; change `main.go` (`reset-admin`).

**Interfaces**
- Produces, with these routes:

| Route | Role | Answer |
|---|---|---|
| `POST /setup` `{code, name, password}` | none | 201 and a session; 403 `setup_code`; 409 `setup_done` |
| `POST /session` `{name, password}` | none | 204 and the cookie; 401 `sign_in_failed`; 429 with `Retry-After` |
| `DELETE /session` | viewer | 204 |
| `GET /me` | viewer | name, role |
| `GET /tokens`, `POST /tokens` `{name, role}`, `DELETE /tokens/{id}` | admin | the token is shown once |
| `GET /system/my-address` | viewer | `{address}` |

```go
func Hash(password string) (string, error)                // argon2id, 19 MiB, 2 rounds, 1 lane; PHC text format
func Check(hash, password string) bool
func NewSetup(db *store.DB, log *slog.Logger) (*Setup, error) // logs a code when no admin exists
type Limiter; func (*Limiter) Wait(now time.Time, address netip.Addr, name string) time.Duration
func VisitorAddress(r *http.Request, trusted []netip.Prefix) netip.Addr
func (*Service) Who(r *http.Request) (httpapi.Person, bool)
```
```sql
CREATE TABLE person  (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, role INTEGER NOT NULL CHECK (role BETWEEN 1 AND 3), password TEXT, made INTEGER NOT NULL) STRICT;
CREATE TABLE session (hash BLOB PRIMARY KEY, person INTEGER NOT NULL REFERENCES person(id) ON DELETE CASCADE, made INTEGER NOT NULL, used INTEGER NOT NULL) STRICT, WITHOUT ROWID;
CREATE TABLE token   (id INTEGER PRIMARY KEY, hash BLOB NOT NULL UNIQUE, name TEXT NOT NULL, role INTEGER NOT NULL, by_person TEXT NOT NULL, made INTEGER NOT NULL, used INTEGER) STRICT;
```
- Decided: session id and token are 32 random bytes; only their SHA-256 is stored. Cookie `csm_session`: `HttpOnly`, `SameSite=Strict`, `Path=/`, and `Secure` unless the request came over plain HTTP from a private address. A session ends after 7 days without use or 30 days in all. Tokens start with `csm_`.
- Decided: password 12 characters or more, no other rule. Hashing runs one at a time.
- Decided: setup code is 20 letters and digits in groups of 5, kept in memory only. After 5 failures in 15 minutes per address or name: wait 1 minute, doubling to 15. A right password during the wait is refused too, with the same answer.
- Decided: `VisitorAddress` reads `X-Forwarded-For` from the right and skips trusted proxies. From an untrusted peer the header is ignored.
- `reset-admin`: deletes all sessions, prints a new code; the next `/setup` sets that admin's password and keeps other people.

- [ ] **Step 1: failing tests**
```go
func TestSetupCodeWorksOnce(t *testing.T)        // second use 409
func TestRestartMakesANewCode(t *testing.T)      // old code 403, new code 201
func TestTwoSetupsAtOnce(t *testing.T)           // 20 at the same time with the right code: one 201, one admin
func TestWrongNameAndWrongPasswordLookTheSame(t *testing.T) // same body and status; both hash once
func TestSignInMemory(t *testing.T)              // 50 at once: peak heap grows under 40 MB
func TestForgedForwardedFor(t *testing.T)        // peer not trusted: peer's address. Trusted peer, "1.1.1.1, 203.0.113.9": 203.0.113.9
func TestSlowDownIsPerVisitor(t *testing.T)      // two visitors behind one trusted proxy: only the guessing one waits
func TestSessionEnds(t *testing.T)               // synctest: 7 days unused, and 30 days used daily
func TestRoleChangeCountsAtOnce(t *testing.T)    // admin made viewer: next request with the old session is 403
func TestStolenDatabaseHoldsNoKeys(t *testing.T) // file bytes contain neither session id nor token
func TestResetAdmin(t *testing.T)                // old session 401, new code works, second person still exists
```
- [ ] **Step 2:** `go test -race ./internal/auth ./internal/httpapi` fails. **Step 3:** implement. **Step 4:** passes; `TestEveryRouteWithEveryRole` covers the new routes by itself.
- [ ] **Step 5: security-reviewer** goes through the table in [security.md](../docs/security.md) and tries each attack that applies. The result is in the pull request.
- [ ] **Step 6:** commit `Accounts: first code, sign-in, roles, tokens, reset-admin`. **The owner approves this merge.**

### Task 3: live updates
**Files:** create `internal/events/hub.go`, `hub_test.go`, `internal/httpapi/events.go`, `events_test.go`; connect `Worker.Notify` and `Worker.Watch`.

**Interfaces**
- Produces:
```go
type Event struct { ID uint64; Kind string; Site string; Data any } // Kind: "bans", "site", "allowlists", "reload"
func NewHub(keep int) *Hub // 1000
func (*Hub) Send(kind, site string, data any)
func (*Hub) Follow(ctx context.Context, after uint64) iter.Seq[Event]
```
- Decided: `GET /events`, `text/event-stream`, `id:` on each event, a comment line every 20 s. Ids start at the server's start time in milliseconds, so an id from before a restart is recognised. If `Last-Event-ID` is older than what is kept, the first event is `reload`. A reader that is 100 events behind gets `reload` too; the sender never waits. Events say *what* changed, not the data. At most 50 connections.

- [ ] **Step 1: failing tests**
```go
func TestResumeMissesNothing(t *testing.T)       // cut after 3 of 10, return with Last-Event-ID: 4 to 10, each once
func TestSleptTooLong(t *testing.T)              // 2,000 events later: first is "reload"
func TestServerRestarted(t *testing.T)           // id from the earlier hub: "reload"
func TestSlowReaderDoesNotHoldOthers(t *testing.T)
func TestSignedOutWhileConnected(t *testing.T)   // session ends: stream closes within 20 s
func TestWatchingOnlyWhileConnected(t *testing.T) // Watch on first reader, done after the last left; no goroutine left
```
- [ ] **Step 2:** `go test -race ./internal/events ./internal/httpapi` fails. **Step 3:** implement. **Step 4:** passes with `-count=20`.
- [ ] **Step 5:** commit `Live updates that catch up after a break`.

### Task 4: safe file changes
**Files:** copy `examples/go/configfile` to `internal/configfile/`; change it to work through a host; add `lock.go`; extend the tests.

**Interfaces**
- Consumes: `host.Target`.
- Produces:
```go
type Files interface { // host.Target gets these two methods
	ReadFile(ctx context.Context, path string) ([]byte, error)
	WriteFile(ctx context.Context, path string, data []byte, mode fs.FileMode) error
}
func Version(b []byte) string
func (e *Editor) Write(ctx context.Context, f Files, path, seen string, next []byte, st Steps) error // one change at a time per site
// Steps, RollbackError and ErrChanged as in the example. Backups go to <data>/files/<site>/<time>-<name>, the newest 20 per file.
```
- Decided: `Health` is asked 3 times, 2 seconds apart, and must be good each time.

- [ ] **Step 1:** the copied tests pass after the change of signature.
- [ ] **Step 2: failing tests:** `TestDiesAfterReload` (health good, then bad: old bytes back, reloaded again, `Undone` true), `TestPageClosedDuringUndo` (ctx cancelled: undo still finishes), `TestUndoFailsToo` (`Undone` false, message names the backup file), `TestTwoChangesSameSite` (second waits; with the old version it gets `ErrChanged`), `TestTwoSitesDoNotWait`.
- [ ] **Step 3:** implement; `go test -race ./internal/configfile` passes, coverage 90% or more.
- [ ] **Step 4:** commit `Changing a file can always be undone`.

### Task 5: sites can be added, changed and removed
Without this a second CrowdSec can only be put in by hand. Full behaviour: [sites and logs](../docs/sites-and-logs.md). This covers CrowdSec in Docker, on this machine and through a helper, with the same steps.
**Files:** create `internal/core/sites/sites.go`, `check.go`, `protect.go` and tests; `internal/httpapi/sites.go`; change `api/openapi.yaml`, `internal/store`, and `main.go` (start and stop a worker when a site is added or removed).

**Interfaces**
- Consumes: `host.Host`, `crowdsec.Cscli.Version`, `AddStreamKey`, `banwatch.Worker`, `store.AddSite`.
- Produces: routes under "Operations" in sites-and-logs.md, and
```go
type Found struct { CrowdSec []Engine; Proxies []Proxy; Logs []Log } // what looking at a machine gave; nothing is changed yet
func (s *Service) Look(ctx context.Context, h host.Host) (Found, error)
func (s *Service) Check(ctx context.Context, h host.Host, e Engine) ([]Result, error) // Result{Code, OK, Fix}
func (s *Service) Add(ctx context.Context, who string, n New) (store.Site, error)
func (s *Service) Remove(ctx context.Context, who string, slug string) error
func Protection(s Site) Shield // the one rule for "what is blocked"; no I/O
```
- [ ] **Step 1: failing tests**
```go
func TestProtectionForEveryCombination(t *testing.T) // all combinations of the table in sites-and-logs.md; e.g. firewall + cloudflare + unconnected proxy: that proxy is "not blocked"
func TestLookChangesNothing(t *testing.T)            // only list, read and version commands were sent
func TestTwoEnginesOnOneHost(t *testing.T)           // both are returned; Add without choosing: ErrChoose
func TestSameCrowdSecTwice(t *testing.T)             // same machine id: ErrKnown with the existing site's slug
func TestCrowdSecTooOld(t *testing.T)                // 1.6.2: Result{Code: "too_old", OK: false}, Fix names the version needed
func TestCancelledHalfway(t *testing.T)              // after the key was made: the key is removed again, no site row
func TestAddStartsAWorkerAndRemoveStopsIt(t *testing.T)
func TestRemoveKeepsCrowdSec(t *testing.T)           // the only change sent: our own key is deleted
func TestRemoveWhileOffline(t *testing.T)            // works; says that our key is still there and how to delete it
```
- [ ] **Step 2:** `go test -race ./internal/core/sites ./internal/httpapi` fails. **Step 3:** implement. **Step 4:** passes.
- [ ] **Step 5:** two lab CrowdSecs: add both by `curl`, ban on both, remove one. Paste the session.
- [ ] **Step 6:** commit `Sites: add, check, change, remove`.

## Done when
- [ ] Each route answers each role as described, proven by the walk in Task 1
- [ ] `curl` can set up, sign in, make a token and follow `/events` on a fresh server; the session is in the pull request
- [ ] security-reviewer found nothing open
