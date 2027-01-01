# 0017. Investigate addresses with asn

Status: the owner asked for it. How it runs is our call. Approved with the whole design on 1 January 2027.

## Why
After a ban people ask: who is this, and where do I report it? [`asn`](https://github.com/nitefood/asn) answers from about twenty public sources, is MIT licensed, and prints JSON.

## Decision
The manager starts the `asn` container for one lookup (`-j <address>`), reads the JSON and removes the container. Off until an admin turns it on. The version is pinned by digest. Results are kept for a day.

## Not chosen
- **Its web server, always on.** Its own documentation says it has no sign-in, and it takes memory all day.
- **Inside our image.** Bash, nmap, mtr and more for a feature many people won't use. Our image is 22.6 MB; `asn` alone is 19 MB.
- **Writing it again in Go.** Twenty outside services to keep working. We could later do the three most useful ones ourselves if `asn` stops being maintained.

## What follows
- It needs Docker on the manager's machine. Elsewhere the page says it isn't available and why.
- The published image is amd64 only ([question 9](../open-questions.md)).
- Tracing the route isn't included: `asn` turns it off in JSON mode, and it would contact the attacker from your server.
- A result never bans anyone by itself.
