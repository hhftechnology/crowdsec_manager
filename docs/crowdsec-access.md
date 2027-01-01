# How we talk to CrowdSec

Short version: **listen for bans, command for everything else, and never through the front door.**

| Job | Way | Cost at 100,000 bans |
|---|---|---|
| Know which bans changed | Local stream with a bouncer key | 3 ms, 26 bytes when idle |
| First fill of our copy | Same stream, once | about 2 s, 17.6 MB, under 20 MB of our memory |
| Ban, unban, allow, install, register | `cscli` | about 30 ms to start |
| Alerts | `cscli alerts list --since`, one alert in full only when opened | small when filtered |
| Hub, bouncers, machines, metrics | `cscli -o json`, after a change or when opened | small |
| Stream not reachable | `cscli decisions list --since`, full list now and then | 2.2 s, 115 MB inside CrowdSec's container for a full list |

## Why the manager can't ban itself
CrowdSec bans addresses it finds in **logs**. The stream goes straight to CrowdSec on the private network, so it never appears in a proxy log. People using the UI do pass the proxy; that is why pages load with few requests, never probe with 404s, and stop at the first 401.

The wizard also offers to allow your own address, and the ban dialog refuses your own address.

## Traps we hit
1. **Removals can come twice.** Two idle answers in a row contained the same removal. Apply by number, and make it harmless to repeat.
2. **A lost answer is lost for good.** CrowdSec marks changes as sent. After any failure, ask for everything.
3. **`--since` shows no removals.** It can't be the only source.
4. **Alerts from a bulk import are huge.** 50 alerts were 5.3 MB. Never list alerts with all their bans.
5. **Full `cscli` lists also cost CrowdSec memory.** Its own use was about 225 MB after two full lists, against about 110 MB after streaming the same bans in a separate run.
6. `cscli parsers reload` does not exist. `cscli simulation status -o json` prints text. The address column holds `Ip:203.0.113.48`.

## Try it
No Docker needed, and it never touches a CrowdSec you already run:

```bash
scripts/crowdsec-lab.sh <unpacked crowdsec image> bench
```

```bash
scripts/crowdsec-lab.sh <unpacked crowdsec image> run bash -c 'cd examples/go && go test -tags integration ./crowdsec'
```
