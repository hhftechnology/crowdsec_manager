# Decision records

One page per decision that would be expensive to change. To change one, add a new record that replaces it.

| # | Decision | Who |
|---|---|---|
| [0001](0001-one-image.md) | One image for every setup | decided by the owner |
| [0002](0002-proxy-modules.md) | One separate module per proxy | decided by the owner |
| [0003](0003-sites.md) | One manager, many sites, many proxies | decided by the owner |
| [0004](0004-lapi-and-cscli.md) | Bans from the local stream, everything else from cscli | decided by the owner |
| [0005](0005-optional-helper.md) | An optional helper for other machines | decided by the owner |
| [0006](0006-sqlite.md) | SQLite with the C driver | our call, measured |
| [0007](0007-api-first.md) | The API description comes first | our call |
| [0008](0008-v3-no-compat.md) | No support for older versions | decided by the owner |
| [0009](0009-step-by-step.md) | Replace one feature at a time | our call |
| [0010](0010-yads.md) | YADS only, in a new web app | decided by the owner |
| [0011](0011-own-globe.md) | Our own small globe | decided by the owner, size measured |
| [0012](0012-needs-you-first.md) | Problems first, numbers after | decided by the owner |
| [0013](0013-safe-writes.md) | Every file change can undo itself | our call |
| [0014](0014-accounts.md) | Sign-in is always on | our call |
| [0015](0015-small-stack.md) | Standard library first | our call |
| [0016](0016-automation.md) | Machines merge, the owner releases | decided by the owner in part |
| [0017](0017-investigate-with-asn.md) | Investigate addresses with `asn`, one run at a time | asked for by the owner, how is our call |
| [0018](0018-decision-models.md) | Decision models advise, our rules decide | asked for by the owner, how is our call |
| [0019](0019-clean-start.md) | v3 starts without the old code | decided by the owner |
| [0020](0020-helper-link.md) | How manager and helper talk | our call, tested |

## Template

```markdown
# NNNN. Short title

Status: proposed | decided by … | replaced by NNNN

## Why
## Decision
## Not chosen
## What follows
```
