# Writing Go here

Copy the shape of [`examples/go`](../examples/go). All of it runs, and the linter checks most of this page.

| Do | Because | See |
|---|---|---|
| Pass `ctx` first, everywhere that waits | Closing a page must stop the work | `crowdsec/cscli.go` |
| Use `context.WithoutCancel` for undoing | The undo must finish after the page is closed | `configfile/configfile.go` |
| Return an iterator or use a callback for long lists | Memory stays flat | `crowdsec/csv.go` |
| Declare the interface where you use it | Small fakes, no import cycles | `core/allowlists` |
| One error type per thing a caller can react to, read with `errors.AsType` | No comparing of text | `crowdsec/stream.go` |
| Wrap with what you were doing: `fmt.Errorf("read CrowdSec changes: %w", err)` | The log tells the story | everywhere |
| Check values at the edge | Inside, a value is known to be good | `allowlists.normalise` |
| Use `net/netip`, never text, for addresses | `::ffff:192.0.2.1` and `192.0.2.1` are the same | same |
| Give each goroutine an owner that waits for it | No leaks | `cscli.Run` |
| Connect parts in `main` | No hidden start-up order | `proxy.Registry` |

| Don't | Instead |
|---|---|
| Package variables that change | A field on a struct |
| `init()` | A function that `main` calls |
| `io.ReadAll` on something without a limit | Stream, or `io.LimitReader` |
| `sh -c` | A list of arguments, with `--` before user text |
| `time.Sleep` in tests | `testing/synctest` |
| `any` in our own types | A real type |
| A helper for one caller | Write it where it is used |
| `//nolint` alone | Name the rule and the reason |

Logs: `slog`, one line per event, with `site`, never with secrets. Errors are logged once, where they are handled.

Comments say why. Code says what.
