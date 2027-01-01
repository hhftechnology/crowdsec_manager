# 0016. Machines merge, the owner releases

Status: decided by the owner in part. Approved with the whole design on 1 January 2027.

## Why
Delivery should be automatic, but the product can lock people out.

## Decision
Pull requests merge into `v3` when all checks and an independent review pass. The owner approves each release. Changes to sign-in, the helper, migrations, workflows and hooks also need the owner. Agents do the merging into `v3` and do not ask each time (owner, 1 January 2027).

## Not chosen
Release on every merge. A person reviews everything.

## What follows
The checks must be worth trusting: a test is never skipped or weakened.
