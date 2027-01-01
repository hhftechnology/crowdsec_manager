# 0002. One separate module per proxy

Status: decided by the owner. Approved with the whole design on 1 January 2027.

## Why
Every proxy can do different things with CrowdSec. Today Traefik is named in 28 Go files and 31 web files.

## Decision
Each proxy has its own package and answers for every feature: supported, needs setup (with steps) or not supported (with the reason). The UI and API draw themselves from that answer.

## Not chosen
One generic layer for all (hides differences and then lies to the user). Plugins loaded at run time (heavier and harder to secure).

## What follows
Some repetition between modules is fine. Shared tests keep words and code in agreement.
