---
name: go-feature-slice
description: Build one server feature end to end, from API to CrowdSec. Use when adding or moving any server feature.
---

# One feature, top to bottom

Worked example: `examples/go` in the handover repository, the "allow an IP" feature.

| Step | File | Rule |
|---|---|---|
| 1. Describe | `api/openapi.yaml` | Route, role, one error shape. Then `make -f checks.mk generate` |
| 2. Rules | `internal/core/<feature>/` | Plain Go. Declares the small interface it needs |
| 3. Test the rules | same folder | Table test, with refused, late and repeated input |
| 4. Connect | `internal/crowdsec/` or `internal/store/` | Implements that interface |
| 5. Route | `internal/httpapi/v1/` | Decode, call, encode. Nothing else |
| 6. Prove | `go test -tags integration` | Against a real CrowdSec |

Steps
1. Write the core test first. Run it. It must fail because the behaviour is missing.
2. Write the least code that passes.
3. Map each core error to a code and plain words in one place.
4. Every change records who did it, and returns what is needed to undo it.
5. A change on several sites answers per site. One offline site never fails the others.

Done when
- [ ] `make -f checks.mk check-go check-api` passes
- [ ] The integration test passes against the supported CrowdSec versions
- [ ] No list is read whole into memory
