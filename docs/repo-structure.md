# Structure of the product repository

```
cmd/crowdsec-manager/        serve | helper | version | reset-admin; the only place parts are connected
api/openapi.yaml             the API, written by hand
internal/
  httpapi/v1/                generated routes + thin handlers
  core/<feature>/            bans alerts allowlists blocklists hub waf captcha rules notify
                             logs traffic reports health backups updates sites people activity
                             investigate assistant
  crowdsec/                  stream, cscli, CrowdSec's files, testdata/ with real captures
  proxy/                     Module, registry, proxytest/
  proxy/<name>/              traefik nginx npm npmplus nginxui caddy caddyui
  host/                      docker/ local/ helper/
  configfile/                safe file changes
  setup/                     finding CrowdSec and proxies, first-run steps
  store/                     SQLite, migrations/
  auth/  events/  platform/
ui/
  src/components/            YADS, copied unchanged
  src/parts/                 our own compositions: SiteSwitcher, IpCell, Globe ...
  src/pages/<area>/          one folder per screen: page, test
  src/api/                   generated types + client
  api-types/                 the generator for the types, apart because it needs an older TypeScript
  package.json               exact versions, with package-lock.json
go.mod                       Go packages: 9 chosen, 21 with what they need
tools/go.mod                 tools only, never in the program: API generator
test/containers/             real CrowdSec and proxies; its own go.mod, so nothing from it ships
deploy/                      compose files, Unraid template, systemd unit: generated from one source
docs/  plans/  .claude/  checks.mk
```

## Rules
- Folders are named after what users know (`bans`), not after patterns (`services`, `utils`).
- A feature owns its types, rules and tests. No shared `models` package.
- A file over 400 lines or a function over 60 needs a written reason.
- An interface lives where it is used, and exists only when two things implement it. A test fake counts.
- Tests sit next to the code. Captured output sits in `testdata/` with the command that made it.
- The packages are in [packages.md](packages.md). Adding one needs the owner.
- Nothing supports an older version: no import from v2, no old names for settings, no old browsers.

## Set up a machine
Go 1.27, Node 26, Docker, `golangci-lint` 2, `make` and a C compiler. Windows works through WSL; the hooks themselves also run on plain Windows.

```bash
make -f checks.mk check
```

## Branches
`feat/<short-name>` into `v3`. The owner merges `v3` into `dev` once, at the end, for v3.0. Nothing goes into `main` (owner, 1 January 2027). Until then the old code stays readable on `main` and `dev`, and after that on `main`.

Commit messages say what changes for the user first: `Ban: show sites that are still waiting`.
