---
name: cscli-contract
description: How to read from and change CrowdSec. Use for any cscli command, the LAPI stream, or a new CrowdSec version.
---

# Talking to CrowdSec

| Need | Use | Why |
|---|---|---|
| Which bans changed | LAPI stream, bouncer key, private address | 3 ms, includes removals |
| Anything that changes CrowdSec | `cscli` | Complete and supported |
| Alerts, hub, bouncers, metrics | `cscli`, only when needed | The API covers part of it |
| LAPI not reachable | `cscli ... --since`, full pass now and then | Slower, still works |

Rules
1. Everything goes through `internal/crowdsec`. Nobody else runs `cscli`.
2. Arguments are a list. User text goes after `--` or in `--flag=value`, so it can never become a flag.
3. One command at a time per site, with a timeout.
4. Read output as a stream. Find CSV columns by name.
5. Exit code 0 is needed but not enough: some commands print text although you asked for JSON.
6. Applying the same change twice must be harmless. CrowdSec can report a removal twice.
7. If a stream answer is lost or cut off, ask for everything next time. CrowdSec will not repeat the missed part.
8. On 401 or 403, stop and tell the user. Do not retry.

New command or new CrowdSec version
1. Add the capture to `scripts/crowdsec-lab.sh` and run it. Commit the real output under `testdata/`.
2. Write the decoder test from that file, then a fuzz test.
3. Run `scripts/crowdsec-lab.sh <root> run go test -tags integration ./internal/crowdsec`.

Known traps
- `cscli parsers reload` does not exist. Reload the CrowdSec service.
- `cscli simulation status -o json` prints plain text. Read `simulation.yaml`.
- The raw list puts the scope in the address column: `Ip:203.0.113.48`.
