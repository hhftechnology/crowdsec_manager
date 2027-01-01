# 0004. Bans from the local stream, everything else from cscli

Status: decided by the owner. Approved with the whole design on 1 January 2027.

## Why
CrowdSec's API must not be hammered, and full `cscli` lists are slow: 2.2 s and 115 to 185 MB for 100,000 bans. `cscli --since` does not show removals.

## Decision
One bouncer key per site follows the local stream, which costs 3 ms and 26 bytes when nothing changed and includes removals. `cscli` makes changes and reads the rest. If the stream is not reachable, `cscli` takes over.

## Not chosen
Only `cscli` (full comparison every 2 hours, removals seen late). Only the API (no hub, bouncers or allowlist changes). Reading CrowdSec's database (breaks with any update).

## What follows
A lost answer needs a full restart of the stream. The address must be private. See `examples/go/crowdsec`.
