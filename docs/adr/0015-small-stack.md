# 0015. Standard library first

Status: our call. Approved with the whole design on 1 January 2027.

## Why
The program has 57 modules today. The selling point is slim.

## Decision
`net/http`, `log/slog` and a small Docker client replace larger packages. The [package list](../packages.md) is complete: a new dependency needs a reason, its size and the owner. Every package is at its newest release.

## Not chosen
Keep Gin and the Docker SDK (easier now, heavier forever).

## What follows
21 modules in the program, measured, against 57 today. Gin alone would add 19. Phase 1 proves the saving of our own Docker client before we commit.
