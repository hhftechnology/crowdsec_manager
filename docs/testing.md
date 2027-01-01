# Testing

A change is proven by output, not by opinion.

| Layer | Example here | Run |
|---|---|---|
| Rules | `core/allowlists/allowlists_test.go` | every save |
| Parsers, from real captures | `crowdsec/crowdsec_test.go` | every save |
| Random input | `FuzzDecodeDecisionsCSV` | briefly in pull requests, longer at night |
| Time and order | `TestCscliTimesOutAndRunsOneAtATime` | every save |
| Memory | `TestStreamMemoryStaysFlat` | every save |
| Every proxy keeps its word | `proxy/proxytest` | every save |
| API: every role, every error | `httpapi/httpapi_test.go` | every save |
| Real CrowdSec | `crowdsec/real_test.go` | pull requests that touch it, and nightly |
| Real proxies: ban, refused, unban, allowed | phase 3 | pull requests that touch one, and nightly |
| Pages: every state | `examples/ui/src/pages/AllowlistPage.test.tsx` | every save |
| Whole journeys in a browser, light, dark, phone | `scripts/check-wireframes.js` shows the style | pull requests |
| Install, upgrade, go back | phase 5 | nightly and before a release |

## Ask for every feature
Empty? One? A hundred thousand? Slow? Cut off halfway? Refused? Sent twice? Changed by someone else? Site offline? Wrong role? Does it touch the right site?

## Floors
90% in `core`, `configfile`, `auth` and `crowdsec`; 80% in `proxy` and `host`; 85% for all new code. A floor shows what is untested. It does not show that tests are good; the reviewer does that.

## Never
Skip a test, retry until green, lower a floor, or write down broken behaviour as the expected result.
