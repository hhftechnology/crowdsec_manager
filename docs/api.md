# API guide

Source: [`examples/api/openapi.yaml`](../examples/api/openapi.yaml), a checked excerpt. Working server code: [`examples/go/httpapi`](../examples/go/httpapi).

## Conventions
| Topic | Rule |
|---|---|
| One site | `/api/v1/sites/{site}/…` |
| All sites | `/overview`, `/bans`, `/events`, `/system` |
| Who may | Each operation names a role: viewer, operator or admin |
| Errors | Always `code`, `message`, `fix` |
| Lists | `cursor`, `limit` up to 200, `synced_at` |
| Sent twice | `Idempotency-Key` returns the first answer again |
| Several sites | 207 with one result per site |
| Slow work | 202 with a job; progress on `/events` |
| Live | One `text/event-stream` for everything |
| What is possible | `/system/capabilities`; clients know no proxy by name |

## Examples

Ban on two sites:

```http
POST /api/v1/bans
Idempotency-Key: 3f0c8f1e-6d0c-4a55-8f0e-9a4f0c6f2b11

{ "value": "203.0.113.48", "duration": "4h", "sites": ["harbor", "office"] }
```
```json
{ "results": [
  { "site": "harbor", "state": "applied" },
  { "site": "office", "state": "queued", "problem": { "code": "site_offline", "message": "Office is offline.", "fix": "The ban is applied when it reconnects." } }
] }
```

Something the proxy can't do:

```json
{ "id": "caddyui", "kind": "caddyui", "features": {
  "ban": { "state": "needs_setup", "steps": ["Create a key here", "Paste it into CaddyUI, Settings, CrowdSec", "Press Check connection"] },
  "captcha": { "state": "unsupported", "reason": "The Caddy bouncer has no captcha" }
} }
```

An error a person can act on:

```json
{ "code": "invalid", "message": "not valid: \"my phone\" is not an address or range" }
```

Live updates. After a broken connection the browser sends the last number, and gets what it missed:

```
id: 8841
event: decision.added
data: {"site":"harbor","id":4,"value":"192.0.2.71","action":"ban","ends_at":"2027-01-01T13:00:00Z"}
```

## Status codes
| Code | Meaning |
|---|---|
| 400 | The request can't be read |
| 401, 403 | Not signed in, role too low |
| 404 | No such site or item |
| 409 | Somebody changed it since you opened it |
| 422 | Readable, but not valid |
| 502 | CrowdSec or the proxy refused; details are in the log |
| 503 | The site is offline and this can't wait |
