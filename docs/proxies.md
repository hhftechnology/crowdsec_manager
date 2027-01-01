# Proxies and what they can do

From each project's documentation. Lines marked *test first* are not proven yet; phase 3 starts with them.

| | Ban | Captcha | WAF | We change its files | Main limit |
|---|---|---|---|---|---|
| Traefik | yes | yes | yes | yes | Needs the community bouncer plugin |
| Nginx | yes | yes | yes | yes | The bouncer is a Linux package; in a container *test first* |
| Nginx Proxy Manager | *test first* | *test first* | *test first* | only `/data/nginx/custom/` | Nothing about CrowdSec in its documentation |
| NPMplus | yes | not confirmed | yes | `crowdsec/crowdsec.conf` | WAF refuses bodies over 10 MiB at first; needs host networking |
| Nginx UI | as Nginx, *test first* | *test first* | *test first* | as Nginx | Nothing about CrowdSec in its documentation |
| Caddy | yes | no | yes | through its admin API | Needs a build with the bouncer |
| CaddyUI | yes | no | yes | no, CaddyUI owns them | Per-route settings stay in CaddyUI |
| None | firewall bouncer | no | no | no | Proxy pages are hidden |

## What we write down per proxy before coding
1. Version and link to its documentation.
2. Where the bouncer and its key go.
3. Which files are ours to change.
4. How to check a config, reload, and tell it is healthy.
5. Where the access log is, and how the real visitor address gets into it.
6. What happens to our settings when its image is updated.

Rule: if we can't do something well, the UI says so and explains the next best way.
