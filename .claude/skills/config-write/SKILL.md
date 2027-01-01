---
name: config-write
description: Change any configuration file of CrowdSec or a proxy. Use whenever code writes a file the user cares about.
---

# Changing a file safely

Use `internal/configfile`. Example: `examples/go/configfile`.

Order: lock the site, read, compare the version the user saw, back up, write in one step, let the tool check it, reload, health check. Any failure restores the old file, reloads again and says so.

1. Send the file's version to the browser. Expect it back. If it differs, show both versions and let the person choose.
2. Keep comments and unknown settings in YAML. Edit the tree, do not rebuild the file.
3. Use the tool's own test: `nginx -t`, `crowdsec -t`, Caddy's admin API, `cscli config show`.
4. The undo must finish even if the browser is closed. Use `context.WithoutCancel`.
5. A single file mounted into a container cannot be replaced by rename. The package handles it; mount folders where you can.
6. Say exactly what happened: "Nginx refused the change. The old file is active again."

Test these: works, changed by someone else, check fails, reload fails, unhealthy afterwards, read-only folder, browser closed halfway.
