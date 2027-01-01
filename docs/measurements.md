# Measurements

Each was run once or twice on one Linux machine with made-up data, so read them as sizes, not promises. Phase 1 repeats them on real logs. "Lab" can be repeated with `scripts/crowdsec-lab.sh`.

## CrowdSec v1.8.3, 100,000 bans (lab)
| | Time | Output | Peak memory of the command |
|---|---|---|---|
| Stream, everything | 1.8 to 2.1 s | 17.6 MB | none |
| Stream, nothing new | 2 to 3 ms | 26 bytes | none |
| Stream, one added and one removed | 3 ms | 365 bytes | none |
| `cscli`, everything, raw | 2.2 to 2.3 s | 7.3 MB | 115 to 118 MB |
| `cscli`, everything, JSON | 2.3 s | 20.5 MB | 185 to 206 MB |
| `cscli`, last 20 s, one row | 0.09 s | one row | 65 MB |
| Alerts of the last 5 s through the API, 50 at most, after a bulk import | 0.72 s | 5.35 MB | none |

CrowdSec itself: 99 MB before, 110 MB after the stream, 143 MB after the alert query. In another run, about 225 MB after two full `cscli` lists.

## `asn` 0.83.0, one run per lookup
The published image, unpacked and run as `nobody` without Docker. Plain `whois` was blocked here, so a real server gets more answers and other times.

| | Time | Largest process | Output |
|---|---|---|---|
| Address | 8.7 s | 13 MB | 1 KB |
| Private address | 0.1 s | 13 MB | 0.5 KB |
| Large network (AS13335) | 27.3 s | 13 MB | 196 KB |

Image: 19 MB compressed, amd64 only. It reported `"result":"ok"` and exit code 0 each time, although some services had not answered.

## Decision models on our 20 sample alerts and 4 problems
llama.cpp b13880, 4 CPU cores, no graphics card. Repeat with `scripts/try-decisions.py`. The samples are made up and few, so this shows what is possible, not how often it is right for real users.

| | Alerts right | Right when 90% sure or more | Attackers called real users | Fixes right | Time per answer | Peak memory |
|---|---|---|---|---|---|---|
| Clef-flash, 9B, Q4 | 18 of 20 | 9 of 9 | 0 of 10 | 4 of 4 | 4.8 s | 11.9 GB |
| d3-nano, Q4 | 12 of 20 | 9 of 10 | 0 of 10 | 3 of 4 | 1.0 s | 2.8 GB |

Two attackers wrote instructions for the model into their request. Neither model followed them. Decision 2.0 Kai and Sol files did not load in this llama.cpp version. Hosted services were not tried: that needs a person to accept their terms. The Go example (`TestLive`) got a right answer from both models above.

## Reading a full list in Go
| | Peak memory |
|---|---|
| Load all JSON, then parse | 54 MB |
| Stream JSON | 9 MB |
| Stream raw CSV | 6 to 8 MB |

## Database: one million addresses, three million log lines
| | Peak memory | Load addresses | Roll up logs | Look up an address | Adds to the program |
|---|---|---|---|---|---|
| SQLite, C driver | 27 MB | 4.3 s | 6.2 s | 9 µs | 3.9 MB |
| SQLite, pure Go | 43 MB | 4.9 s | 7.0 s | 11 µs | 6.8 MB |
| DuckDB, 64 MB limit | over 107 MB | 1.3 s | stopped after 100 s | not run | 80 MB |

## Map, gzipped
| | Size |
|---|---|
| Ours: code | 11 KB |
| Ours: country shapes | 38 KB |
| Finer country shapes, not used | 230 KB |
| MapLibre, plus tiles | 274 KB |
| globe.gl | 594 KB |
| cobe, dots only | 7 KB |

## The product today (commit 8cdb022)
| | |
|---|---|
| Go tests cover | 17.9% of the code, 11.7% of the handlers |
| Web | 28 tests pass, 34 lint errors |
| Phone app | all 43 test files fail to start |
| Server program | 27 MB, 18 MB stripped |
| Memory when idle, nothing connected | 26 MB |
| Image | 22.6 MB compressed |
| First page | about 264 KB gzipped |
| Known data race | 73 handlers share one Docker client variable |
