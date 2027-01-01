---
name: api-contract
description: Change the HTTP API. Use before touching api/openapi.yaml, a route, an error or an event.
---

# The API is the product

The web app, the phone app and scripts all use the same API.

1. Edit `api/openapi.yaml` first. Then `make -f checks.mk generate`.
2. Address: `/api/v1/sites/{site}/…`. Only things about all sites live outside: `/overview`, `/bans`, `/events`, `/system`.
3. Each operation has an `operationId`, a one-line summary and `x-role`.
4. Errors have one shape: `code` (stable), `message` (plain words), `fix` (what to do). Never leak internal details.
5. Lists: `cursor` and `limit`, newest first, at most 200. Include `synced_at`.
6. Changes that could be sent twice take `Idempotency-Key`.
7. Changes on several sites answer 207 with one result per site.
8. Slow work returns 202 and a job. Progress arrives on `/events`.
9. After v3.0: only add. Never rename, remove or make stricter.

Done when
- [ ] `make -f checks.mk check-api` passes
- [ ] Each role is tested, including not signed in
- [ ] Every button in the UI has an operation here
