# Phase 1a: server base. Implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** a new program that starts, keeps its own database, reaches CrowdSec in Docker or on the same machine, and always knows the current bans of every site.

**Architecture:** new packages under `internal/`. `cmd/crowdsec-manager` is the only place that connects them. One worker per site follows the ban stream and writes to SQLite.

**Tech stack:** Go 1.27.5 standard library, `mattn/go-sqlite3` 1.14.55. Nothing else in this plan.

**Spec:** [design](../docs/design.md) sections 4.1 to 4.3.2 and 4.9, [architecture](../docs/architecture.md), [data](../docs/data-model.md). The examples in `examples/go` are the starting point: read, copy, then change the module path to `crowdsec-manager/internal`.

**Works on:** branch `feat/<task>` into `v3`, after [phase 0](phase-0-clean-start.md).

## Global constraints
- Go 1.27.5. Packages only from [packages.md](../docs/packages.md), at those versions.
- v3 reads no v2 database, backup or setting, and never writes into a v2 data folder.
- `internal/core` imports no HTTP, Docker, proxy or `crowdsec` package. `store` imports none of ours.
- No shell. Commands are lists of arguments, user text after `--`.
- Every call that waits takes `ctx` first. Every list is streamed or has a limit.
- No package variable that changes, no `init()`. Files up to 400 lines, functions up to 60.
- One CrowdSec command at a time per site. One writer to the database.
- Stream: every 30 s, and every 5 s while someone watches. Stop on 401 and 403.
- Coverage: 90% in `crowdsec`, 80% in `host`, 85% elsewhere.
- Each task ends with `make -f checks.mk check-go` green.

## Review focus
| Could go wrong | A person expects | Test in |
|---|---|---|
| The new program is pointed at the v2 data folder | It stops with a clear sentence and changes nothing | Task 2 |
| The disk is full during a full ban list | The old list stays complete; the log says why | Task 2 |
| The CrowdSec container was recreated and has a new id | The next command works without a restart of the manager | Task 3 |
| CrowdSec's clock differs from ours | Bans run out at the right moment | Task 6 |
| Docker answers, then hangs | The command ends at its timeout; other sites go on | Task 6 |

## Files
| File | Holds |
|---|---|
| `cmd/crowdsec-manager/main.go` | `run`, subcommands, connecting parts |
| `internal/platform/config.go`, `server.go` | Settings; starting and stopping the web server |
| `internal/store/store.go`, `bans.go`, `backup.go`, `migrations/0001_start.sql` | Database |
| `internal/host/host.go`, `hosttest/`, `local/`, `docker/` | Reaching a machine |
| `internal/crowdsec/` | Stream, `cscli`, CSV, allowlists |
| `internal/banwatch/worker.go` | One worker per site |

---

### Task 1: an empty program that starts and stops cleanly
**Files:** create `cmd/crowdsec-manager/main.go`, `main_test.go`, `internal/platform/config.go`, `config_test.go`, `server.go`, `.golangci.yml` (from `examples/go`, module path changed).

**Interfaces**
- Produces:
```go
// package main
func run(ctx context.Context, args, environ []string, stdout, stderr io.Writer) int // 0 ok, 1 failed, 2 wrong use

// package platform
type Config struct {
	Addr           string         // CSM_ADDR, default ":8080"
	DataDir        string         // CSM_DATA, default "/data"
	TrustedProxies []netip.Prefix // CSM_TRUSTED_PROXIES, comma separated, default none
}
func LoadConfig(environ []string) (Config, error)
func OldSettings(environ []string) []string // names of v2 settings that are set; the list is every name read in internal/config/config.go on main
func Serve(ctx context.Context, addr string, h http.Handler, ready func(net.Addr)) error // returns nil after ctx ends; waits 10 s for requests
```

- [ ] **Step 1: failing tests**
```go
func TestVersion(t *testing.T)            // run(ctx, {"version"}) == 0, stdout starts with "crowdsec-manager "
func TestUnknownCommand(t *testing.T)     // run(ctx, {"srve"}) == 2, stderr contains `unknown command "srve"`
func TestServeFinishesARunningRequest(t *testing.T) // cancel ctx while a handler sleeps 1 s: the client still gets 200, Serve returns nil
func TestBadAddressInSettings(t *testing.T) // CSM_TRUSTED_PROXIES=abc: error contains "CSM_TRUSTED_PROXIES" and "abc"
func TestOldSettingsAreNamed(t *testing.T)  // INCLUDE_PANGOLIN=true and CSM_ADDR=:1 give exactly ["INCLUDE_PANGOLIN"]
```
- [ ] **Step 2:** `go test ./cmd/crowdsec-manager ./internal/platform` fails: undefined names.
- [ ] **Step 3:** implement. `serve` answers `GET /health` with `{"status":"ok"}`. Each old setting gives one log line: `INCLUDE_PANGOLIN is a v2 setting and does nothing in v3`. Version and commit come from `debug.ReadBuildInfo`, overridable with `-ldflags -X main.version`.
- [ ] **Step 4:** same command passes.
- [ ] **Step 5: prove the import rules.** Add `import _ "net/http"` to a new file in `internal/core/x`, run `golangci-lint run ./internal/core/...`, expect `core knows nothing about HTTP`. Delete the file.
- [ ] **Step 6:** commit `New program: starts, stops, says which old settings do nothing`.

### Task 2: the database
**Files:** create `internal/store/store.go`, `bans.go`, `backup.go`, `store_test.go`, `bans_test.go`, `migrations/0001_start.sql` (copy of `examples/db/schema.sql` without its two `PRAGMA` lines; those are set on connect).

**Interfaces**
- Produces:
```go
var ErrV2Data = errors.New("this folder holds data of version 2; give version 3 its own empty folder")

func Open(ctx context.Context, dir string) (*DB, error) // file manager.db; migrates; folder mode 0700, file 0600
func (*DB) Close() error
func (*DB) Backup(ctx context.Context, path string) error // VACUUM INTO

type Site struct { ID int64; Slug, Name, Setup, Reach string; Seen time.Time }
func (*DB) AddSite(ctx context.Context, s Site) (Site, error)
func (*DB) Sites(ctx context.Context) ([]Site, error)
func (*DB) SawSite(ctx context.Context, id int64, at time.Time) error

type Ban struct {
	ID int64; Scope string; First, Last netip.Addr; Value, Action, Reason, Origin string; Ends time.Time
}
func (*DB) WriteBans(ctx context.Context, site int64, full bool) (*BanWriter, error)
func (*BanWriter) Put(ctx context.Context, b Ban) error
func (*BanWriter) Delete(ctx context.Context, id int64) error
func (*BanWriter) Commit(ctx context.Context) error // full: also removes what the answer did not contain
func (*BanWriter) Rollback() error
func (*DB) BansAt(ctx context.Context, site int64, a netip.Addr, now time.Time) ([]Ban, error)
```
- Decided: migrations are numbered files; the number reached is `PRAGMA user_version`; each runs in one transaction; before the first one on an existing database, `Backup` writes `backups/before-<number>.db`.
- Decided: a full answer is stored in transactions of 1,000 rows, each row marked with a new `sync` number. `Commit` deletes rows with an older number. Until then old rows stay, so a broken full answer loses nothing.
- Decided: connection settings `journal_mode=WAL`, `foreign_keys=ON`, `busy_timeout=5000`, `cache_size=-8192`. One `sql.DB` with one connection writes, a second with 4 reads (`mode=ro`).

- [ ] **Step 1: failing tests**
```go
func TestV2FolderIsRefused(t *testing.T)     // dir with settings.db: ErrV2Data, and the folder listing and the file's bytes are unchanged. Same with history.db
func TestBrokenMigrationLeavesOldData(t *testing.T) // a second migration with a wrong statement: Open fails, user_version and rows are as before, backups/before-2.db opens
func TestRangeContainsAddress(t *testing.T)  // ban 192.0.2.0/29: BansAt 192.0.2.7 finds it, 192.0.2.8 does not, ::ffff:192.0.2.7 finds it, 2001:db8::1 does not
func TestSameNumberOnTwoSites(t *testing.T)  // ban 1 on harbor and on cabin; deleting it on harbor keeps cabin's
func TestFullAnswerCutOff(t *testing.T)      // 3,000 old bans; full answer stops after 1,500 rows, Rollback: all 3,000 old bans are still found
func TestFullAnswerRemovesMissing(t *testing.T) // old bans 1,2,3; full answer 2,3,4; afterwards exactly 2,3,4
func TestExpiredBanIsHidden(t *testing.T)    // Ends one second before now: BansAt returns none, row still exists
func TestDeleteTwice(t *testing.T)           // second Delete of the same id returns nil
func TestDiskFull(t *testing.T)              // PRAGMA max_page_count makes Put fail: old bans complete, error names the database file
func BenchmarkPut100k(b *testing.B)          // report MB and time; compare with docs/measurements.md
```
- [ ] **Step 2:** `go test -race ./internal/store` fails: undefined names.
- [ ] **Step 3:** implement. `netip.Addr.Unmap()` before storing; compare `length(first)` in the query, so IPv4 and IPv6 never mix.
- [ ] **Step 4:** tests pass. `go test -bench Put100k -benchmem ./internal/store`: note the numbers in `docs/measurements.md`.
- [ ] **Step 5:** commit `Database: own folder, safe migrations, bans by range`.

### Task 3: a small Docker client
**Files:** create `internal/host/docker/client.go`, `exec.go`, `files.go`, `client_test.go`, `fake_test.go`, `real_test.go` (tag `integration`).

**Interfaces**
- Produces:
```go
func New(addr string) (*Client, error) // "unix:///var/run/docker.sock" or "tcp://host:port"; anything else is an error
type Container struct { ID, Name, Image, State string; Labels map[string]string; Mounts []Mount }
func (*Client) List(ctx context.Context) ([]Container, error)
```
plus the methods of `host.Host` from Task 4, where `target` is the container **name**.
- Decided: path prefix `/v1.44`. Names are resolved by Docker on each call; ids are never kept. `Exec` uses the raw stream and splits it with the 8-byte header; exit code other than 0 is `*host.ExitError`.

- [ ] **Step 1: failing tests** against a fake engine on a unix socket. Each test starts its own.
```go
func TestExecSplitsOutput(t *testing.T)      // frames 1,2,1 in odd chunk sizes: stdout "ab", stderr "x"
func TestExecExitCode(t *testing.T)          // exit 3: errors.AsType[*host.ExitError], Code == 3, stderr kept up to 4 KB
func TestExecStdin(t *testing.T)             // 1 MB in arrives whole, then end of input
func TestExecStopsWithContext(t *testing.T)  // cancelled: returns within 100 ms, no goroutine left (synctest)
func TestContainerRecreated(t *testing.T)    // same name, new id between two calls: both work
func TestReadFileTooLarge(t *testing.T)      // 5 MB: host.ErrTooLarge, and not more than 4 MB was read
func TestMissingContainer(t *testing.T)      // errors.Is(err, host.ErrNotFound)
func TestSocketNotAllowed(t *testing.T)      // permission denied: message names the socket path and "group"
```
- [ ] **Step 2:** `go test -race ./internal/host/docker` fails. **Step 3:** implement with `net/http` and a unix dialer. **Step 4:** passes.
- [ ] **Step 5: real Docker.** `go test -tags integration ./internal/host/docker`: starts `alpine`, writes, reads, runs `cat`, removes it.
- [ ] **Step 6: is it worth it?** Build once with this client and once with `moby/moby/client` 0.6.4, both stripped. Write both sizes in ADR 0015. **If ours saves under 3 MB, stop and ask the owner to allow the SDK.**
- [ ] **Step 7:** commit `Small Docker client`.

### Task 4: one way to reach a machine
**Files:** create `internal/host/host.go`, `internal/host/hosttest/hosttest.go`, `internal/host/local/local.go`, `local_test.go`; the Docker client gets the same test.

**Interfaces**
- Produces:
```go
type Host interface {
	Exec(ctx context.Context, target string, argv []string, stdin io.Reader, stdout, stderr io.Writer) error
	ReadFile(ctx context.Context, target, path string) ([]byte, error) // up to 4 MB
	WriteFile(ctx context.Context, target, path string, data []byte, mode fs.FileMode) error // whole or not at all
	Service(ctx context.Context, target string, a Action) (Status, error)
	Logs(ctx context.Context, target string, since time.Time, follow bool) (io.ReadCloser, error)
}
type Action string // "status", "reload", "restart"
type Status struct { Running bool; Since time.Time }
type ExitError struct { Code int; Stderr string }
var ErrNotFound, ErrTooLarge, ErrNotAllowed error

type Target struct { Host Host; Name string }
func (t Target) Exec(ctx context.Context, argv []string, stdin io.Reader, stdout, stderr io.Writer) error // satisfies crowdsec.Execer

func hosttest.Run(t *testing.T, h host.Host, target, dir string) // the same behaviour for every host
```
- `local.New(roots ...string)`: target is a systemd unit name; files only inside `roots`, opened with `os.Root`.

- [ ] **Step 1: failing tests.** `hosttest.Run` checks: output and exit code; text with spaces, quotes and `$(id)` arrives unchanged; write then read gives the same bytes and mode; a write that is cancelled leaves the old file; a missing file is `ErrNotFound`. For local also: `TestPathOutsideRoot` with `../etc/passwd` and with a symbolic link out of the root: `ErrNotAllowed`.
- [ ] **Step 2:** `go test -race ./internal/host/...` fails. **Step 3:** implement; `WriteFile` writes beside the file, syncs, renames. In Docker: copy to `<path>.csm-new`, then `mv -- <new> <path>` by `Exec`. **Step 4:** passes for both.
- [ ] **Step 5:** commit `Docker and this machine behave the same`.

### Task 5: talking to CrowdSec
**Files:** copy `examples/go/crowdsec/*` to `internal/crowdsec/` and `examples/go/core/allowlists/*` to `internal/core/allowlists/`; add `internal/crowdsec/setup.go`, `setup_test.go`; `scripts/crowdsec-lab.sh` comes with the bundle.

**Interfaces**
- Consumes: `host.Target` as `crowdsec.Execer`.
- Produces: everything in the example (`Stream`, `Sink`, `Cscli`, `Decision`, `Allowlists`, `StatusError`), plus:
```go
func (c *Cscli) Version(ctx context.Context) (string, error)                   // "1.8.3"
func (c *Cscli) AddStreamKey(ctx context.Context, name string) (string, error) // bouncers add -o raw; replaces a key of that name
func (a Allowlists) Lists(ctx context.Context) ([]allowlists.List, error)
func (a Allowlists) Create(ctx context.Context, name, about string) error
// new in core/allowlists
type List struct { Name, About string; Entries int }
var ErrExists = errors.New("already exists")
```
- Decided: bouncer name `crowdsec-manager`. A version older than the previous minor release is reported, not worked around.

- [ ] **Step 1:** the copied tests pass: `go test -race ./internal/crowdsec ./internal/core/...`.
- [ ] **Step 2: failing tests** from captured output in `testdata/`, each with the command that made it: `TestVersion`, `TestAddStreamKeyReplacesOld` (calls are exactly `bouncers delete`, `bouncers add`), `TestKeyIsNeverInAnError` (the command fails after printing the key: the error text does not contain it), `TestListsEmpty` (`null` and `[]` both give no lists, no error), `TestCreateExisting` (`errors.Is(err, allowlists.ErrExists)`).
- [ ] **Step 3:** implement; tests pass.
- [ ] **Step 4: real CrowdSec**, newest and previous minor release: `scripts/crowdsec-lab.sh <root> run go test -tags integration ./internal/crowdsec`. Expect `ok` twice. `TestStreamMemoryStaysFlat` with 100,000 bans stays under 20 MB.
- [ ] **Step 5:** commit `CrowdSec: stream, commands, allowlists`.

### Task 6: one worker per site
**Files:** create `internal/banwatch/worker.go`, `sink.go`, `worker_test.go`; change `cmd/crowdsec-manager/main.go` to start one per site.

**Interfaces**
- Consumes: `store.WriteBans`, `store.SawSite`, `crowdsec.Stream.Pull`, `crowdsec.DecodeDecisionsCSV`, `crowdsec.StatusError.Permanent`.
- Produces:
```go
type State string // "full", "following", "fallback", "stopped"
type Worker struct {
	Site   store.Site
	Pull   func(ctx context.Context, s crowdsec.Sink) error // Stream.Pull
	Full   func(ctx context.Context, s crowdsec.Sink) error // cscli decisions list -o raw
	Recent func(ctx context.Context, since time.Duration, s crowdsec.Sink) error
	Store  *store.DB
	Notify func(Change) // site, state, number of changes; for live updates in phase 1b
	Log    *slog.Logger
}
type Change struct { Site string; State State; Added, Removed int; Problem string }
func (w *Worker) Run(ctx context.Context) // until ctx ends
func (w *Worker) Watch() (done func())    // someone is looking: 5 s instead of 30 s
```
- Decided: end time = our clock when the answer arrived + `Decision.Left`, so CrowdSec's clock does not matter. Retry after 1, 2, 4 ... 60 s with up to 20% random. Fallback after 3 network failures; the stream is tried again every 5 minutes. In fallback: changes every 5 min (30 s while watched), everything every 2 h. Each pull has a timeout of 60 s.

- [ ] **Step 1: failing tests**, all in `synctest.Test`
```go
func TestFollowsEvery30Seconds(t *testing.T)   // 10 minutes, nobody watching: 20 or 21 pulls, no cscli call
func TestWatchingIsFaster(t *testing.T)        // Watch for 1 minute: 12 or 13 pulls; after done(): 30 s again
func TestLostAnswerAsksForEverything(t *testing.T) // Pull fails halfway: old bans still found; next pull is a full one
func TestRefusedKeyStops(t *testing.T)         // 403: state "stopped", no further pull in 24 h, Problem says what to do
func TestFallsBackAndReturns(t *testing.T)     // 3 dial errors: Recent is used; stream answers again: "following"
func TestOneSlowSiteDoesNotDelayAnother(t *testing.T) // harbor hangs: it ends after 60 s; cabin's pulls stay on time
func TestOtherClock(t *testing.T)              // CrowdSec is one hour ahead, ban has 10 min left: gone for us after 10 min
func TestStopsQuickly(t *testing.T)            // cancel during a pull: Run returns, nothing half stored
```
- [ ] **Step 2:** `go test -race ./internal/banwatch` fails. **Step 3:** implement. **Step 4:** passes with `-count=20`.
- [ ] **Step 5: see it work.** Lab CrowdSec, one site, `crowdsec-manager serve`; `cscli decisions add -i 203.0.113.99`; within 30 s `sqlite3 manager.db 'SELECT count(*) FROM decision'` goes up by 1. Paste the output in the pull request.
- [ ] **Step 6:** commit `Every site is followed by its own worker`.

## Done when
- [ ] All tests pass with `-race`; the two integration runs passed on both CrowdSec versions
- [ ] The program uses under 30 MB with one site and nobody watching (`VmRSS` after 10 minutes)
- [ ] Pulling the cable of one site changes nothing for the other

## Stop and ask the owner if
- our Docker client saves under 3 MB,
- a budget can't be met,
- the stream does not behave as in [measurements](../docs/measurements.md).
