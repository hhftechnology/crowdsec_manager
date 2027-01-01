# 0001. One image for every setup

Status: decided by the owner. Approved with the whole design on 1 January 2027.

## Why
Today Pangolin and independent installs use different images and branches, so fixes are made twice.

## Decision
One image. At the first start it finds out, or asks, how the server is set up: independent, Pangolin with tunnels, Pangolin without, or standalone with no proxy.

## Not chosen
Keep two images (double work, already drifting). One image per proxy (many builds, users pick wrong).

## What follows
Detection must be honest and overridable. The `:independent` tag retires with v3: it is not published again and does not become an alias (owner, 1 January 2027). The README tells people on it what to use instead.
