# Architecture

One Go program with the web app inside it. It keeps its own small copy of what CrowdSec knows, so pages are fast and CrowdSec is left alone.

## The parts

```mermaid
flowchart LR
  B[Browser] --> A
  P[Phone app, scripts] --> A
  subgraph M[CrowdSec Manager]
    A[API v1] --> C[Features<br/>bans, alerts, hub, WAF ...]
    C --> DB[(SQLite)]
    C --> CP[CrowdSec port]
    C --> PX[Proxy modules]
    CP --> HP[Host port]
    PX --> HP
    CP -- ban stream --> DB
  end
  HP -- Docker socket --> H1[Site on this host]
  HP -- no Docker --> H2[Site on this machine]
  HP -- helper connects out to us --> H3[Site on another machine]
```

| Part | Knows | Must not know |
|---|---|---|
| `core/<feature>` | The rules of a feature | HTTP, Docker, any proxy |
| `httpapi` | Routes, roles, errors | Rules |
| `crowdsec` | `cscli`, the stream, CrowdSec's files | HTTP routes, proxies |
| `proxy/<name>` | One proxy | Other proxies |
| `host` | How to reach a machine | What runs on it |
| `store` | SQL | Everything else |

The linter enforces this table: [`examples/go/.golangci.yml`](../examples/go/.golangci.yml).

## A change, from click to proof

```mermaid
sequenceDiagram
  actor U as Person
  participant W as Web app
  participant A as API
  participant F as Bans
  participant C as cscli
  participant S as Ban stream
  U->>W: Ban 203.0.113.48 on all sites
  W->>A: POST /bans (Idempotency-Key)
  A->>A: signed in? role is operator?
  A->>F: ban on harbor, cabin, office, mail
  F->>F: own address? on an allowlist?
  par each site on its own
    F->>C: decisions add
    C-->>F: done
  and office is offline
    F->>F: keep as a waiting change with an end time
  end
  F-->>W: 207: 3 applied, 1 waiting
  W-->>U: Banned. Office follows. Undo
  S-->>W: the ban is really active
```

## How data stays fresh

```mermaid
stateDiagram-v2
  [*] --> Full
  Full: Ask for everything
  Follow: Ask for changes
  Fallback: Use cscli
  Stop: Stop and tell the user
  Full --> Follow: complete answer stored
  Follow --> Follow: complete answer stored
  Follow --> Full: answer lost or cut off
  Full --> Fallback: stream not reachable
  Fallback --> Full: reachable again
  Full --> Stop: key refused
  Follow --> Stop: key refused
```

A full answer is written next to the current copy and swapped in at the end, so a page never shows half a list. Bans that run out are hidden by their end time without asking CrowdSec.

## The setups it must handle

```mermaid
flowchart TB
  M[One manager]
  M --> H
  M --> C
  M --> O
  M --> E
  subgraph H[Harbor: Pangolin with tunnels, Unraid]
    HC[CrowdSec] --- HT[Traefik, same host]
    HC --- HN[Nginx on a VPS, through a helper]
  end
  subgraph C[Cabin: independent, through a helper]
    CC[CrowdSec] --- CU[CaddyUI]
  end
  subgraph O[Office: independent, offline now]
    OC[CrowdSec] --- OP[NPMplus]
    OC --- ON[NPM on a second Docker host]
  end
  subgraph E[Mail: standalone]
    EC[CrowdSec] --- EF[Firewall bouncer, no proxy]
  end
```

Full list with what to test for each: [setups.md](setups.md).

## Running it
- One process, one data folder, one port. No message queue, no cache server.
- One worker per site. A slow or broken site never holds up another.
- Work with a fixed limit everywhere: one CrowdSec command per site, one writer to the database, one reader per log file, 200 rows per page.
- On stop: finish the current file change or undo it, close streams, save log positions.
