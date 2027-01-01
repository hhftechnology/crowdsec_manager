# Questions for the owner

| # | Question | We suggest | Needed before |
|---|---|---|---|
| 1 | ~~Is the design approved?~~ | **Answered:** yes, on 1 January 2027, with a fresh install without v2 data | Done |
| 2 | ~~May the YADS components be copied into a public repository?~~ | **Answered:** yes, it is MIT licensed. Keep its notice | |
| 3 | Delete the branch `claude/epic-ptolemy-1zpffp` in the public product repository? It holds an early copy of the design | Yes, now that this repository exists | Any time |
| 4 | ~~Are the contributors of issue #139 invited to send their fixes?~~ | **Not needed:** v2 gets no fixes. Their findings become tests for v3, with credit in the release notes | |
| 5 | ~~Is there a v2.5?~~ | **Answered:** no, only v3 | Done |
| 6 | Which machine or service runs the nightly container tests? | GitHub's own runners. Until the nightly file can be on the product's default branch, it lives in the private handover repository and uses its Actions minutes. The owner can change this | Phase 0 |
| 7 | May the manager check for updates on the internet? | Yes, once a day, can be turned off. The menu shows "Update ready" from this | Phase 2 |
| 8 | May investigations be off until an admin turns them on? | Yes, because other services see each address you look up | Phase 2 |
| 10 | ~~Which decision service do we suggest?~~ | Answered: all four are offered, each with a caution notice | Done |
| 12 | Who makes test keys for Cloudflare, vLLM Semantic Router and Jev, and accepts their terms? | The owner, kept as secrets of the private repository | Phase 2 |
| 13 | ~~May the limit for the first page go from 150 to 180 KB?~~ | **Answered:** yes | Done |
| 14 | ~~May work start in the product repository?~~ | **Answered:** yes, on branches for v3. Releases still need the owner | Done |
| 15 | ~~May the helper be built before the proxies?~~ | **Answered:** yes, and it must be very robust | Done |
| 16 | Who keeps the key that signs releases? Helpers refuse an update without it | GitHub's own signing for the release workflow, so no key has to be kept | Helper task 7 |
| 11 | Does "support" mean finding the right fix inside the app? | We assumed so. A chat that writes text needs another kind of model and is not planned | Phase 2 |
| 9 | `asn` is published for amd64 only. May we build the same version for ARM too? | Yes, from its own Dockerfile, with its licence notice. Otherwise Raspberry Pi users don't get investigations | Phase 2 |
