# Assistant

A second opinion on what CrowdSec found, free and optional. [Wireframe](../wireframes/index.html): `#assistant`. Why this way: [decision 0018](adr/0018-decision-models.md). Working code: [`examples/go/decide`](../examples/go/decide), for all four services.

## How a decision is made
```mermaid
flowchart LR
  E[New alert] --> R{Clear by rule?}
  R -- yes --> N[CrowdSec's own answer stands]
  R -- no --> B{Free amount left?}
  B -- no --> N
  B -- yes --> M[Ask the model<br/>facts only, fixed options]
  M -- no usable answer --> N
  M --> P{Our policy}
  P -- suggest, or not sure --> W[Waiting for you]
  P -- auto, sure, undoable --> D[Done, with Undo]
  W -- right or wrong --> C[Counts towards Auto]
```

## Tasks
| Task | Modes | The most it can do alone |
|---|---|---|
| How long to ban | off, suggest, auto | Make a ban longer, 7 days at most |
| What to notify about | off, suggest, auto | Skip a repeat. System problems always come through |
| Was this a mistake? | off, suggest | Nothing. Unbanning needs a person |
| Find the fix for a problem | off, suggest | Nothing. It picks from our own fixes and documents |

## The four services
The owner decided that all four are offered. None is chosen for people and one is active at a time. Checked on 1 January 2027; check again before each release.

| Service | Cost | Auto | Where we stop |
|---|---|---|---|
| **Clef-flash at Cloudflare** | 10,000 neurons a day free, about 2.9 million tokens or 5,800 questions of 500 tokens. Workers Free then answers with an error, Workers Paid charges. [Price](https://developers.cloudflare.com/workers-ai/platform/pricing/), [model](https://developers.cloudflare.com/workers-ai/models/clef-flash/), [errors](https://developers.cloudflare.com/workers-ai/platform/errors/) | yes | 2.3 million tokens a day, 60 questions a minute |
| **vLLM Semantic Router** | Free key. [Terms](https://app.vllm-sr.ai/terms), [limits](https://app.vllm-sr.ai/docs/limits) | **no** | 2 million tokens a day, 30 questions a minute, 1 at a time |
| **Jev** by TypeSafe | $0.042 per million tokens. We found no free amount. [Models and price](https://docs.typesafe.ai/models), [errors](https://docs.typesafe.ai/api/errors) | yes | The daily limit the person sets. It can't start without one |
| **Your own server**, llama.cpp or the same API | Free | yes | 60 questions a minute, 1 at a time |

### Caution notices
Shown before a service can be turned on, with a box to tick, and for as long as it is in use. The code, the wireframes and this page must say the same; `scripts/check-cautions.js` checks it. When the meaning changes, raise `CautionVersion`: the service then stops until someone has read the new text.

- **Cloudflare:** Facts about attacks go to Cloudflare. The free daily amount is shared with everything else in your account. On a Workers Paid plan, Cloudflare charges for use above it.
- **vLLM Semantic Router:** For research and testing only. Commercial use is not allowed. Everything sent is stored, used to train models and may be published without names. You must be 18 or older and use your own key. Not for decisions where a mistake is serious, so Auto is not available.
- **Jev:** This costs money: $0.042 per million tokens read. Facts about attacks go to TypeSafe. We stop at the daily limit you set, but the bill comes from TypeSafe.
- **Your own server:** Free and private, but it needs a strong machine: Clef-flash used 12 GB of memory and took 5 seconds per answer without a graphics card. Smaller models made many more mistakes in our test. You keep the server updated and closed to others.

What we can say in public: "Works with four services, two of them free for everyday use: your own Cloudflare account or your own server." Not: "free AI for everyone", because the limits belong to someone else, and not that vLLM Semantic Router is free for daily use.

## Safeguards
Each row has tests that run for all four services. [`decide_test.go`](../examples/go/decide/decide_test.go), [`more_test.go`](../examples/go/decide/more_test.go).

| Risk | Safeguard |
|---|---|
| Nobody read the risks | No start without the current caution version accepted |
| A bill | "Stay free" blocks paid services. Jev needs a daily limit. Tokens are counted before asking, at the highest possible number, and saved first. A restart, many questions at once or a wrong clock can't pass the limit |
| Terms broken | vLLM Semantic Router can only suggest, also if someone changes the setting by hand |
| Private data leaves | Only the fields of `Facts`: kind of attack, counts, earlier bans, kind of network, up to 5 file names. No address, host name, user name or log line. Everything after `?` is dropped, and parts that look like an address, a person or a key become `*` |
| An attacker talks to the model | It can only pick one of our options. It can't unban, allow or open anything |
| A strange or broken answer | Thrown away unless every option has a probability, they add up to 1, and the choice is the most likely |
| The service is down or busy | One try, then a wait: 30 seconds, doubling to 1 hour, or as long as the service says. A used-up day waits until midnight UTC |
| The key is refused | Stops until the settings change |
| The key leaks | Never in an error or a log. Redirects are not followed. Hosted services only over https |
| "Your own server" is used to reach something else | Checked while connecting: no link-local addresses, where cloud providers hand out passwords; without https only your own network |
| A new model is worse | The count of right answers belongs to one service and model. Any change starts at zero |
| Auto goes wrong quietly | At most 20 actions an hour, then it asks. Each has Undo and is listed with its facts, model and probability |
| One service fails | We never switch to another by ourselves, because the person agreed to send data to this one only |

The same facts are asked once a day at most.

## Tests
- `go test -race ./decide`: every safeguard, for all four services, against a test server. 97% of the lines.
- We removed 32 safeguards one at a time. Tests failed for 31. The last is a second check for answers that are too large; without it they are still refused.
- `go test -fuzz FuzzRead ./decide` and `-fuzz FuzzCleanPath`: random answers and file names. Run each for a minute every night.
- `TestLive`: one real question to each service you have a key for. Done for your own server with two models. **Not done for Cloudflare, vLLM Semantic Router and Jev**: a person has to accept their terms and make the key. Run it before the first release and once a week.

## Still to find out
- Whether Cloudflare's answer is wrapped in `result`. The example reads both forms; we had no account to try.
- How good it is on real alerts. Our test had 20 made-up ones. Collect 200 real ones, without addresses, and agree on the right answer before Auto ships.

## Done when
- [x] Every safeguard has a test for all four services, in the example code
- [ ] `TestLive` passes for all four with real keys
- [ ] The service is unreachable for an hour and nobody notices except on this page
- [ ] The free amount can't be passed, also after a restart
- [ ] 200 real alerts: at least 95% right among the answers that would act alone
