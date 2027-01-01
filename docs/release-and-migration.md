# Releases, and starting with v3

## From a change to a release
```mermaid
flowchart LR
  A[Branch] --> B[Pull request into v3] --> C{Checks and<br/>independent review}
  C -- pass --> D[Merged by the owner] --> E[Test image] --> F[Release candidate<br/>with report]
  F --> G{Owner} -- approves --> H[Signed image, notes, tags] --> I{Starts and<br/>bans?}
  I -- yes --> J[latest]
  I -- no --> K[latest stays on the old one,<br/>owner is told]
```

## From v2.4.1 or the independent image
v3 is a fresh install. It does not read v2 data.

The `:independent` tag retires with v3. Once v3 is released, people on it change the image to `hhftechnology/crowdsec-manager:latest`. Before that, `latest` is still v2 for Pangolin, so they stay where they are.

1. Stop the old manager. CrowdSec and the proxies keep running and keep blocking.
2. Start v3 with its own **new** data folder. If it finds a v2 database there, it stops and says so, and changes nothing.
3. The log shows a one-time code. Open the page, enter it, create the admin.
4. Confirm what was found: setup, proxies, CrowdSec. A test ban proves it works.

| Stays, because CrowdSec or the proxy holds it | Lost | Set again |
|---|---|---|
| Bans, allowlists, alerts, rules, hub items, captcha and bouncer settings | The manager's own history, statistics and v2 backups | Schedules, notifications of the manager, Docker hosts |

**Going back to v2:** start the old image with the old folder. v3 never touched it.

**From one v3 release to the next** nothing is lost: a backup first, then the update. Tested for every release.

## v2
No further v2 release is planned. v2.4.1 has no sign-in: never open its port 8080 to the internet.
