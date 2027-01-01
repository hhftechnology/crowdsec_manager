# 0018. Decision models advise, our rules decide

Status: the owner asked for it. How it works is our call. Approved with the whole design on 1 January 2027.

## Why
Small servers get many alerts and have no security team. Decision models answer fixed questions with a probability and write no text, which suits this better than a chat model.

## Decision
- **One small client, any service.** Clef, vLLM Semantic Router, Jev and llama.cpp share one request format, the System One API. Adding a service means an address, a key and a model name.
- **Four services: Clef-flash at Cloudflare, vLLM Semantic Router, Jev, your own server.** Decided by the owner. None is preselected, and each has a caution notice that must be read first.
- **vLLM Semantic Router can only suggest.** Its terms say not to rely on it for high-risk decisions.
- **Never more than one service, and no switching by itself.** People agree to send data to one company, not to four.
- **Off at first. Then suggest. Auto per task**, after 50 judged answers with at most 1 in 20 wrong.
- **Auto only does things that can be undone and only make protection stronger or quieter.** It never unbans or allows.
- **"Stay free" is on.** We count tokens and stop before the free amount ends. A paid service needs a daily limit.

## Not chosen
- **The model decides bans.** CrowdSec does that in milliseconds, without the internet, and can be explained.
- **A model inside our image.** The good one needs 12 GB of memory. Our whole program aims for tens of MB.
- **One shared key that we pay for.** Every install would share one limit, and the key would leak.
- **Suggesting one service.** We first planned to suggest Cloudflare. The owner wants people to choose.
- **A chat model.** It can be talked into things and may invent advice.

## What follows
Without a service, nothing changes for the user. No feature may depend on the assistant.
