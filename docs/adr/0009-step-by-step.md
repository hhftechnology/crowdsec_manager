# 0009. Replace one feature at a time

Status: replaced by [0019](0019-clean-start.md) on 1 January 2027.

## Why
Only 17.9% of the Go code is tested, so one big switch could not be proven safe.

## Decision
Each feature moves to the new structure and its old code is deleted in the same change. There is always something that can be released.

## Not chosen
One big rewrite branch (months without a release, no proof).

## What follows
Old and new live side by side for a while, with a list that only shrinks.
