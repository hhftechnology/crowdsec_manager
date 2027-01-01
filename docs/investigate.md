# Investigate an address

Who is behind an address, is it known for attacks, and where can I report it? Optional, part of IP lookup. [Wireframe](../wireframes/index.html): `#lookup`. Why this way: [decision 0017](adr/0017-investigate-with-asn.md).

## What people do
1. An admin turns it on once. The dialog says what is downloaded and who will see the addresses.
2. Open an address, press **Investigate**. About 10 seconds later the result is there, also if you left the page.
3. Then: write an abuse report from your own alerts, ban the whole network, or copy the result.

## How it runs
```mermaid
sequenceDiagram
  actor U as Operator
  participant A as API
  participant I as Investigate
  participant D as Docker
  participant N as asn container
  U->>A: POST /investigations
  A->>I: public address or AS number?
  I->>I: kept result younger than a day?
  I->>D: create, start
  D->>N: asn -j 198.51.100.23
  N-->>I: JSON
  I->>D: remove
  I-->>U: job.progress, done
```

| Setting of the container | Why |
|---|---|
| Image by digest, never `latest` | We tested that one |
| No port, no volume, no Docker socket, own network | It can't reach the manager or your proxy |
| `--read-only`, small temporary `/tmp`, all capabilities dropped, user `nobody` | Nothing to change or keep |
| 64 MB memory, 64 processes, 60 s, then stopped and removed | A hanging service can't pile up |
| One at a time, ten waiting | Outside limits are small |

The locked-down settings are still to be proven in Docker; the measurements ran without it, as `nobody`.

## Rules we learned from running it
- **`"ok"` doesn't mean complete.** When a service fails, `asn` leaves the field out and still says `"ok"`. We list what is missing and never show it as clean.
- **Error text can end up in a field.** A failed name lookup gave the network name `S13335.asn.cymru.com has no TXT recor`. The reader drops it.
- **`good` means "nobody reported it".** Say "No reports found", never "safe".
- **Free limits are small.** GreyNoise answered here with a limit of 25 a week. That is why results are kept and nothing runs by itself.
- **All text comes from strangers.** Host names and tags are shown as text, never as HTML or links.

Working reader with the captured output: [`examples/go/investigate`](../examples/go/investigate).

## Who sees what
Each service sees the address you look up and your server's own address. They include RIPEstat, Team Cymru, pWhois, PeeringDB, CAIDA, ip-api, ipapi.is, StopForumSpam, ffraud, GreyNoise and Shodan InternetDB; IPQualityScore, ipinfo.io and Cloudflare Radar use your own key. The investigated address is never contacted. Check each service's terms before commercial use; ip-api's free service is for non-commercial use only.

## Done when
- [ ] Off, ready, running, done, failed and "not available here" all have a screen
- [ ] Private, reserved and wrongly written addresses are refused before anything starts
- [ ] A missing service is named, tested with the captured output
- [ ] The container is gone after success, failure, timeout and restart of the manager
- [ ] The container's settings above are checked by a real Docker test
- [ ] A viewer can read results and can't start one
