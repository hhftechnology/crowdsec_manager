# 0006. SQLite with the C driver

Status: our call, measured. Approved with the whole design on 1 January 2027.

## Why
One million addresses and three million log lines must fit in little memory.

## Decision
SQLite through the C driver: 27 MB peak and 9 µs per address lookup. One writer, many readers.

## Not chosen
SQLite in pure Go: 43 MB. DuckDB: over 107 MB and an 80 MB program. Postgres: a second container.

## What follows
Builds need a C compiler for amd64 and arm64.
