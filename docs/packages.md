# Packages

The whole list. Anything else needs the owner, a reason and its size ([decision 0015](adr/0015-small-stack.md)). Every package is at its newest release on 1 January 2027, and nothing is kept for older versions.

Ready to copy: [`examples/packages/go/go.mod`](../examples/packages/go/go.mod) and [`examples/packages/ui/package.json`](../examples/packages/ui/package.json), each with its lock file.

| | Today | v3 |
|---|---|---|
| Go packages in the program, with what they need | 57 | 21 |
| Of those, chosen by us | 14 | 9 |
| UI packages in the page | 37 | 19 |

## Go 1.27.5: in the program
| Package | Version | For | Licence |
|---|---|---|---|
| `mattn/go-sqlite3` | 1.14.55 | Database ([why](adr/0006-sqlite.md)). Needs a C compiler | MIT |
| `oapi-codegen/runtime` | 1.11.0 | Reading values in the generated API code | Apache 2.0 |
| `go.yaml.in/yaml/v4` | 4.0.0 | CrowdSec's and Traefik's files | Apache 2.0 |
| `golang.org/x/crypto` | 0.62.0 | Password storage (argon2id) | BSD |
| `go-webauthn/webauthn` | 0.18.2 | Passkeys. The heaviest: brings 9 others | BSD |
| `coreos/go-oidc/v3` | 3.22.0 | Company sign-in | Apache 2.0 |
| `golang.org/x/oauth2` | 0.38.0 | Needed by the one above | BSD |
| `coder/websocket` | 1.8.17 | Terminal and helper only | ISC |
| `oschwald/maxminddb-golang/v2` | 2.10.1 | Country and network of addresses in logs, from CrowdSec's own files | ISC |

A program that uses all nine is 12.1 MB before our own code. Gin alone, which today's program uses, brings 19 packages and makes 14.2 MB.

**With Go's own library, so no package:** routes, logs (`slog`), Docker, schedules, live updates, two-step codes, calls to decision services, unpacking backups.

**Gone from today:** Gin with CORS and gzip, the Docker SDK, compose-go, NATS, zap, gorilla/websocket, robfig/cron, jsonparser, geoip2-golang.

**When changing a YAML file:** writing it back with the package keeps comments but loses empty lines and changes indents (tested). So use it to *find* the line, then change only that line.

### Tools, never in the program
| Tool | Version | For |
|---|---|---|
| `oapi-codegen` | 2.9.0 | Server code from `api/openapi.yaml`. Tried on our example: it compiles |
| `golangci-lint` | 2.16.0 | Code rules |
| `govulncheck` | newest | Known problems in packages. Finds none in this list |
| `testcontainers-go` | 0.45.0 | Real CrowdSec in tests. Has its own `go.mod` |

## UI: in the page
| Package | Version | For | Loaded |
|---|---|---|---|
| `react`, `react-dom` | 19.3.1 | | First |
| `@base-ui/react` | 1.10.0 | What YADS is built on | First, per part |
| `tailwind-variants`, `tailwind-merge`, `clsx` | 4.2.2, 3.7.3, 2.1.1 | Needed by YADS | First |
| `lucide-react` | 1.98.0 | Icons, only those used | First |
| `@fontsource/inter`, `@fontsource-variable/geist-mono` | 6.0.3, 6.0.2 | Fonts from our own server | First |
| `@tanstack/react-query` | 5.109.0 | Loading and keeping data | First |
| `openapi-fetch` | 0.17.0 | Calls to the API, with types | First |
| `wouter` | 3.13.0 | Pages and links. 3 KB; React Router is 16 to 34 KB | First |
| `@tanstack/react-virtual` | 3.15.7 | Long lists. 14 KB | Lists |
| `codemirror` with `lang-yaml` and `merge` | 6.0.2 | Editing files and seeing changes. 150 KB | Those two pages |
| `@xterm/xterm`, `addon-fit` | 6.0.0, 0.11.0 | Terminal. 88 KB | That page |
| `uqr` | 0.1.3 | QR codes for phones and two-step sign-in. 4 KB | Those dialogs |

Sizes are gzipped. All are MIT, ISC or Unlicense; the fonts are OFL.

**Written ourselves:** the globe ([why](adr/0011-own-globe.md)), small charts, forms, dates (the browser knows them).
**Not used:** Redux or another store, a form library, a date library, Recharts, axios, Radix.

### Tools for building and testing
Vite 8.4.6, TypeScript 7.1.2, Tailwind 4.3.5, `@vitejs/plugin-react` 6.4.0, Vitest 5.1.2, Testing Library 16.3.3, jsdom 31.3.0, MSW 3.0.13, Playwright 1.66.1, axe 4.14.1, Oxlint 1.100.0 with `oxlint-tsgolint` 7.1, Knip 6.59.0, shadcn 4.24.1 (fetches YADS). Node 26 LTS.

## Where the newest version needed help
| Problem | What we do | Remove it when |
|---|---|---|
| `openapi-typescript` refuses TypeScript 7 | It lives in `ui/api-types/` with its own TypeScript 5.9. Its output works with 7. Nothing of it ships | It accepts 7 |
| `typescript-eslint` refuses TypeScript 7 | Oxlint instead of ESLint. It found all five mistakes we planted | Stays |
| YADS expects `tailwind-variants` 3 | [`src/tv.ts`](../examples/ui/src/tv.ts), one small file with a test. Also 21 KB lighter | YADS moves to 4 |
| Fetching YADS puts old versions of three packages back | `npm run yads` raises them again at the end | YADS moves |

## Staying on the newest
- Lock files hold exact versions. A bot opens one pull request a week per group; all checks run; it merges itself when they pass.
- A new main version (4 to 5) is its own pull request with its notes read by a person or the reviewer agent.
- A known security problem is handled the same day.
- CrowdSec: the newest release and the one before it are tested every night. An older one gets "Update CrowdSec" instead of half-working pages.
