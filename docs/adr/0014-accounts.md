# 0014. Sign-in is always on

Status: our call. Approved with the whole design on 1 January 2027.

## Why
Today's `main` has no sign-in, accepts every origin and opens container terminals.

## Decision
First start prints a one-time code to create the admin. Roles: viewer, operator, admin. Passkeys, two-step sign-in and company sign-in are options.

## Not chosen
A shared token (no roles, no history). Leave it to the proxy (many people forget).

## What follows
`reset-admin` on the server always gets you back in.
