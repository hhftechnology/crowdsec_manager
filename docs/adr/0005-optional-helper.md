# 0005. An optional helper for other machines

Status: decided by the owner. Approved with the whole design on 1 January 2027.

## Why
CrowdSec or a proxy may run outside Docker or on another server.

## Decision
Docker and this machine work without extras. For anything else, the same program runs as a helper, connects out to the manager and offers a fixed list of operations.

## Not chosen
Helper always needed (harder simple installs). SSH (keys with too much power, no Windows or NAS story).

## What follows
The helper is a security boundary. It never runs free commands, and its own file decides what is allowed.
