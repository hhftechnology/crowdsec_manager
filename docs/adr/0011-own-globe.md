# 0011. Our own small globe

Status: decided by the owner, size measured. Approved with the whole design on 1 January 2027.

## Why
The home page needs a live globe, and the page budget is 120 KB.

## Decision
A canvas globe with a flat view, drawn from country shapes: about 50 KB gzipped. No map tiles, so no outside service learns who uses it.

## Not chosen
MapLibre (274 KB plus tiles). globe.gl (594 KB). cobe (7 KB, but no countries to press).

## What follows
We maintain one small file. Every number is also in a table.
