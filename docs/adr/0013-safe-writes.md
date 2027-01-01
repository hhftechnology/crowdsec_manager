# 0013. Every file change can undo itself

Status: our call. Approved with the whole design on 1 January 2027.

## Why
A bad proxy file takes all sites offline.

## Decision
Check, back up, write in one step, test with the tool's own check, reload, health check. Any failure brings back the old file.

## Not chosen
Write and hope. Git in the config folder (surprises users, and does not test anything).

## What follows
Every module must know how to check and how to tell it is healthy.
