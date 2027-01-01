# Phase 1h: the helper. Implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** one command on another machine, and the manager can use its CrowdSec, proxy and logs as if they were here. It keeps working through broken lines, restarts, full disks and updates.

**Architecture:** the same program, run as `crowdsec-manager helper`. It is an ordinary HTTP server on a connection that it opened itself ([0020](../docs/adr/0020-helper-link.md)). On the manager, `helper.Host` satisfies `host.Host`, so CrowdSec code, ban workers and proxy modules notice no difference.

**Tech stack:** as 1a, plus `coder/websocket` 1.8.17.

**Spec:** [design](../docs/design.md) 4.4, [security](../docs/security.md), [sites and logs](../docs/sites-and-logs.md), skill `helper-protocol`.

**Before starting:** [1a](phase-1a-server-base.md) tasks 1 to 5 are merged. Task 1 here can start earlier. Every pull request needs `security-reviewer` and the owner.

## Global constraints
- No operation takes a free command. Each is a typed request that the helper checks against its own file.
- The manager can never widen that file.
- No encryption, framing or keep-alive of our own.
- Idle: 15 MB of memory on the helper. 10 helpers add at most 10 MB to the manager.
- Every answer is streamed or has a limit. At most 32 requests at once.
- A change is applied once, or not at all, and the manager learns which.
- CrowdSec and the proxies go on working when the helper is stopped, updated or removed.
- Coverage: 90%. Each task: `make -f checks.mk check-go`.

## Review focus
| Could go wrong | A person expects | Test in |
|---|---|---|
| The line dies between a change and its answer | The change is not done twice; the result is known after reconnecting | Task 5 |
| The machine was copied, so two helpers have the same key | The second is refused, and the site says so | Task 4 |
| The manager comes back from an old backup | Helpers paired later say "pair again" and don't hammer it | Task 4 |
| The clock of the machine is wrong by years | It still connects | Task 1 |
| The update is broken | The old version runs again within a minute | Task 7 |

## Files
| File | Holds |
|---|---|
| `internal/helper/link/` | The connection, from `examples/go/helperlink` |
| `internal/helper/pair/` | Codes and keys |
| `internal/helper/agent/` | Runs on the other machine: policy, operations, reconnecting, updates |
| `internal/helper/hub.go`, `host.go` | On the manager: who is connected; `host.Host` through it |
| `internal/store/helpers.go`, `migrations/0002_helper.sql` | Name, public key, version, last seen |
| `cmd/crowdsec-manager/helper.go` | `helper`, `helper code`, `helper list`, `helper remove` |
| `test/containers/helper_test.go` | Real machines, bad lines |

---

### Task 1: the connection
**Files:** copy `examples/go/helperlink` to `internal/helper/link`; add `dial.go`, `accept.go`.

**Interfaces**
- Produces: `Serve`, `Client`, `ErrWrongKey` as in the example, plus:
```go
func Dial(ctx context.Context, manager *url.URL, name string) (net.Conn, error) // GET /helper/connect, as WebSocket
func Accept(w http.ResponseWriter, r *http.Request) (name string, c net.Conn, err error)
```
- Decided: pings after 15 s of silence, 10 s to answer. WebSocket messages up to 64 KB. The address may be `https://` or `http://`. A system proxy (`HTTPS_PROXY`) is used.

- [ ] **Step 1: failing tests**, beside the copied ones
```go
func TestThroughAReverseProxy(t *testing.T)   // httputil.ReverseProxy in between: works; recorded bytes do not contain the sent text
func TestLineChangedOnTheWay(t *testing.T)    // one byte flipped: the connection ends with an error, no wrong answer
func TestWrongClock(t *testing.T)             // tls.Config.Time ten years ahead: connects
func TestNotAManager(t *testing.T)            // address answers 200 with HTML: error says "no CrowdSec Manager answers at <address>"
func TestHugeMessage(t *testing.T)            // 10 MB WebSocket message before the handshake: closed, memory flat
func FuzzAccept(f *testing.F)                 // random bytes instead of TLS: never panics, ends within 10 s
```
- [ ] **Step 2:** `go test -race ./internal/helper/link` fails. **Step 3:** implement. **Step 4:** passes with `-count=20`; fuzz 60 s.
- [ ] **Step 5:** commit `Helper: the connection`.

### Task 2: pairing
**Files:** `internal/helper/pair/pair.go`, `pair_test.go`, `internal/store/helpers.go`, `migrations/0002_helper.sql`, `cmd/crowdsec-manager/helper.go`.

**Interfaces**
```go
type Code struct { Secret [16]byte; Manager [16]byte } // Manager: first half of SHA-256 of its public key
func (c Code) String() string            // "csm-" and 52 letters and digits, base32
func ParseCode(s string) (Code, error)   // spaces and lower case are fine
func (m *Manager) NewCode(ctx context.Context, who, name string) (Code, time.Time, error) // 10 minutes; only its hash is stored
func (m *Manager) Join(ctx context.Context, secret [16]byte, key ed25519.PublicKey) (Helper, error)
func Join(ctx context.Context, manager *url.URL, c Code, own ed25519.PrivateKey) (ed25519.PublicKey, error) // on the helper
var ErrCodeUsed, ErrCodeExpired, ErrOtherManager error
```
- Decided: while pairing, the helper checks the manager's key against the code **before** it sends the secret. Keys lie in `/data/helper.key`, mode 0600, made on first start. `Join` from the same key with the same code twice gives the same answer, so a lost answer does no harm. Five wrong codes from one address: one minute pause.

- [ ] **Step 1: failing tests:** `TestPairs`, `TestCodeWorksOnce`, `TestCodeExpires` (synctest, 10 min + 1 s), `TestAnotherManagerAnswers` (`ErrOtherManager`, and the secret was never sent), `TestLostAnswer`, `TestGuessing`, `TestKeyFileReadableByOthers` (refuses to start and names the file), `TestCodeIsNeverLogged`.
- [ ] **Steps 2 to 4:** fail, implement, pass. **Step 5:** by hand: `helper code` here, `helper --server ... --code ...` in a second container. Paste both outputs.
- [ ] **Step 6:** commit `Helper: pairing`.

### Task 3: what a helper may do
**Files:** `internal/helper/agent/policy.go`, `ops.go`, tests; `internal/helper/host.go`, `host_test.go`.

**Interfaces**
```go
type Policy struct {
	Services []Service `json:"services"` // {name, in: "docker"|"system", commands: ["cscli","crowdsec"], folders: ["/etc/crowdsec"], restart: true}
	Terminal bool      `json:"terminal"` // default false
}
func LoadPolicy(path string) (Policy, error) // /data/helper.json; unknown fields are an error
func Handler(p Policy, docker, local host.Host) http.Handler
func NewHost(c *http.ClientConn) host.Host   // on the manager
```
| Route on the helper | Does | Limit |
|---|---|---|
| `GET /hello` | Version, system, what it may do | |
| `POST /exec/{service}` | One of `commands` with arguments; input, output and exit code streamed | 10 min |
| `GET`, `PUT /file/{service}?path=` | Inside `folders`, through `os.Root` | 4 MB |
| `POST /service/{service}/{status,reload,restart}` | | 2 min |
| `GET /logs/{service}?since=&follow=` | | 8 at once |
| `GET /bans/{service}` | CrowdSec's `/v1/decisions/stream`, nothing else there | |

- Decided: without a file, the helper looks once for CrowdSec and known proxies, writes the file with the smallest rights, and prints it. Changing it needs access to that machine. `cscli` as allowed command still can't read outside: paths in its arguments are not limited, so a service never gets `sh`, `bash`, `env` or `docker` as command; `LoadPolicy` refuses them.

- [ ] **Step 1: failing tests.** `hosttest.Run` passes over a real link, **unchanged**: same tests as Docker and local. And:
```go
func TestNotInTheFile(t *testing.T)      // unknown service, command "sh", folder outside, symbolic link out: host.ErrNotAllowed, nothing ran
func TestShellInPolicy(t *testing.T)     // LoadPolicy error names the service
func TestCancelKillsTheCommand(t *testing.T) // the process and its children are gone within 1 s
func TestHugeOutput(t *testing.T)        // 1 GB of output, nobody reads: helper under 15 MB, other requests answer
func TestBanStreamThroughHelper(t *testing.T) // crowdsec.Stream works with no change; 100,000 bans, memory flat
func TestErrorsKeepTheirKind(t *testing.T) // ErrNotFound, ErrTooLarge, ErrNotAllowed and *ExitError arrive as themselves
func FuzzRoutes(f *testing.F)            // paths, services, arguments: nothing outside the policy
```
- [ ] **Steps 2 to 4:** fail, implement, pass. **Step 5:** commit `Helper: fixed operations`.

### Task 4: always connected, never a burden
**Files:** `internal/helper/agent/run.go`, `internal/helper/hub.go`, tests.

**Interfaces**
```go
func Run(ctx context.Context, cfg Config, log *slog.Logger) error // ends only with ctx, or when it was removed
type Hub struct { ... }
func (h *Hub) ServeHTTP(w http.ResponseWriter, r *http.Request)
func (h *Hub) Host(id int64) (host.Host, error)        // ErrOffline{Since}
func (h *Hub) Remove(ctx context.Context, id int64) error // ends the connection at once
type Problem string // "offline", "twice", "removed", "version"
```
- Decided: a new try after 1, 2, 4 ... 60 s, plus up to 50% random, starting again at 1 s after five good minutes. "Removed" and "unknown key": one try every 10 minutes and a clear log line. A second connection with the same key replaces the first only if the first doesn't answer a ping within 2 s; otherwise it is refused as "twice". A request while offline fails at once; nothing is queued for later.

- [ ] **Step 1: failing tests**, in `synctest` where no real line is needed: `TestComesBack` (manager stopped for an hour), `TestHundredHelpersDoNotArriveTogether` (at most 20 tries in any second), `TestRemoved` (ends within 1 s, in the middle of a command), `TestTwice`, `TestOldBackup`, `TestHalfOpenLine` (old one is dead: the new one is accepted within 3 s), `TestOfflineAnswersAtOnce`, `TestOneHelperDoesNotSlowAnother`, `TestNoGoroutineLeft` (1,000 connects and ends).
- [ ] **Steps 2 to 4:** fail, implement, pass with `-count=20`. **Step 5:** commit `Helper: stays connected`.

### Task 5: a change happens once
**Files:** `internal/helper/agent/once.go`, tests.
- Decided: each changing request has an `Idempotency-Key`. The helper writes "started" to `/data/done.log` before, and the result after. A repeat with the same key gets the stored result; while it still runs, it waits for it. "Started" without a result after a restart is answered `unknown`, and the manager reads the real state before it says anything. 1,000 entries, 24 hours. File writes carry the SHA-256 of the old content; if it differs, nothing is written (`ErrChanged`).
- Reading is never stored.

- [ ] **Step 1: failing tests:** `TestLineDiesBeforeTheAnswer`, `TestSentTwiceAtOnce`, `TestHelperKilledInTheMiddle` (kill -9 during a write: old or new file, never half; answer `unknown`), `TestFileChangedByAPerson`, `TestDiskFull` (refused before it starts), `TestLogDamaged` (half last line: starts, drops that line).
- [ ] **Steps 2 to 4:** fail, implement, pass. **Step 5:** commit `Helper: no change twice`.

### Task 6: installing it
**Files:** `deploy/helper/compose.yml`, `crowdsec-manager-helper.service`, `internal/helper/agent/doctor.go`, `docs/helper.md`.
- `crowdsec-manager helper check` prints one line per item, each with the fix: address reachable, key, clock, Docker, CrowdSec, rights on each folder, free disk. Exit code 1 if one fails.
- The service runs as its own user with `NoNewPrivileges`, `ProtectSystem=strict`, `ReadWritePaths` for the folders, `MemoryMax=64M`, `Restart=always`. Reaching a system CrowdSec needs its group or root: `helper check` says which and why.
- [ ] **Step 1: failing tests:** one per line of `check`. **Step 2:** real installs in the nightly lab: Debian and Alpine with Docker, Debian with the CrowdSec package, arm64 by emulation. **Step 3:** reboot the Debian machine: back within a minute without help.
- [ ] **Step 4:** commit `Helper: install and check`.

### Task 7: updating itself
**Files:** `internal/helper/agent/update.go`, tests; release workflow.
- Decided: if versions differ, only `hello` and `update` work, and the site says "Updating". The manager names a version; **the helper loads it from our release page itself and checks the signature**, so a manager that was taken over can't send a program. An older version than the running one is refused.
- As a service: new file beside the old one, start it with `helper check`, then switch and restart. It must connect within 60 s, otherwise the old file comes back.
- In Docker: the helper starts the new container beside itself with the same settings. The new one connects, then removes the old. If it doesn't connect within 60 s, the old one removes it. Without rights to do that, the site shows the command.
- Needs [question 16](../docs/open-questions.md).
- [ ] **Step 1: failing tests:** `TestUpdates`, `TestWrongSignature`, `TestOlderVersion`, `TestNewOneCrashes`, `TestNewOneCannotConnect`, `TestPowerLostWhileSwitching` (stop after every step: one version always starts), `TestNoInternet` (says so, tries again hourly).
- [ ] **Steps 2 to 4:** fail, implement, pass, as service and in Docker. **Step 5:** commit `Helper: updates itself and goes back`.

### Task 8: try to break it
**Files:** `test/containers/helper_test.go`, `nightly.yml` (in the handover repository, see [phase 0, task 3](phase-0-clean-start.md)).
- [ ] Two machines (containers on separate networks), manager and helper, real CrowdSec. Between them a small TCP program of our own that delays, cuts, freezes and throttles.

| Attack | Must hold |
|---|---|
| Line cut at a random moment, 500 times, while bans are added and files written | Each ban there exactly once, no half file, every result right or `unknown` |
| 2 s delay, 5% cuts, 50 KB/s | Every page's data arrives; nothing waits longer than its timeout |
| Helper, manager, Docker and CrowdSec killed in turn | All back within a minute, nobody has to act |
| 24 hours, weekly by hand | Memory and open files at the end within 10% of the first hour |
| 50 helpers at one manager | Manager under 60 MB |
| A false manager that sends everything a helper could misunderstand | Nothing outside its file, no crash |

- [ ] The short version (5 minutes) runs on every pull request that touches `internal/helper`; the long one nightly.
- [ ] `security-reviewer` goes through [security.md](../docs/security.md) line by line. Every finding becomes a test.
- [ ] Commit `Helper: broken on purpose, still works`.

## Done when
- [ ] `hosttest` passes for Docker, this machine and the helper with the same file
- [ ] All of 1a works for a site behind a helper, with no `if helper` outside `internal/helper`
- [ ] Every row of task 8 holds, seven nights in a row
- [ ] The owner paired a real second machine with one command

## Stop and ask the owner if
- an operation seems to need a shell,
- memory limits can't be met,
- updating in Docker needs more rights than the helper has today.
