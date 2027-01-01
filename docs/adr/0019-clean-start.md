# 0019. v3 starts without the old code

Status: decided by the owner on 1 January 2027. Replaces [0009](0009-step-by-step.md).

## Why
Only v3 is built, v2 gets no more releases, and v3 reads nothing from v2. So there is nothing that old code must keep running.

## Decision
The branch `v3` begins with one commit that removes the old program. Everything after it is new. `main` and `dev` keep the old code to look things up. At the end the owner merges `v3` into `dev`. Nothing goes into `main` (owner, 1 January 2027).

## Not chosen
Replacing feature by feature beside the old code: needs a second app at `/legacy` and double checks. Fixing v2 first: work that is thrown away.

## What follows
- No product can be released from `v3` until phase 5. Test builds show progress from phase 1 on.
- People on v2.4.1 get no fixes. It has no sign-in, so its port must stay private.
- The bugs found in v2 (issue #139 and our own) become tests for v3.
