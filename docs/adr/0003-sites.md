# 0003. One manager, many sites, many proxies

Status: decided by the owner. Approved with the whole design on 1 January 2027.

## Why
People run CrowdSec at home, in a cabin, at the office and on a mail server with no proxy.

## Decision
A *site* is one CrowdSec with none, one or several proxies, each possibly on another machine. Every record, route and cache belongs to a site. "All sites" is a real view.

## Not chosen
One manager per CrowdSec (many logins). Adding sites later (would change every route and table).

## What follows
Site is part of every address from day one. Each site answers for itself, so one that is offline never blocks the rest.
