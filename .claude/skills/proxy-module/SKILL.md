---
name: proxy-module
description: Add or change support for a reverse proxy. Use for Traefik, Nginx, NPM, NPMplus, Nginx UI, Caddy, CaddyUI and any new one.
---

# A proxy module

Example: `examples/go/proxy/traefik` and `examples/go/proxy/caddyui`.

1. Research from the tool's own documentation. Note the link and version in `docs/proxies.md`: where the bouncer goes, which files are ours, how to test the config, how to reload, where the access log is.
2. Create `internal/proxy/<name>/` with `New(Settings) proxy.Module` and a one-line conformance test.
3. Answer every feature: `supported`, `needs_setup` with steps, or `unsupported` with the reason in plain words.
4. Implement a small interface only for what really works. Conformance fails if words and code disagree.
5. Change files only through `configfile.Write` (see `config-write`).
6. Register it in `cmd/crowdsec-manager/modules.go`.
7. Add a container test: start the proxy, ban an IP, get refused, unban, get through.
8. Add the ready-made compose file and the wizard steps.

Never
- Change files another tool owns.
- Replace the user's image without asking.
- Import another module.
- Report success before the proxy answered a health check.
