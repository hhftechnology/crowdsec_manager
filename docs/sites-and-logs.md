# Sites and logs

A **site** is one CrowdSec and everything it protects: proxies, a firewall, and the logs it reads. People add, see and change all of it in the UI. Wireframes: `#sites`, `#add`, `#manage`, `#sources`, and `#combos` for every combination.

## Where logs go
Logs stay on the machine that writes them. CrowdSec on that machine reads them. This manager gets counts, alerts, and the lines someone opens. So ten sites cost about as little memory as one, and a slow line to a site never loses an attack.

| The log is | Who reads it | What we do |
|---|---|---|
| On the machine of the site's CrowdSec | That CrowdSec | Write one file in `acquis.d/`, test, reload |
| On another machine, without its own CrowdSec | A CrowdSec there without its own ban list (a *log reader*). It reports to the site | Install or connect it, register it, approve it |
| On a device that can only send syslog | The site's CrowdSec, as syslog receiver | Add a syslog source on a private address |
| Of another, separate CrowdSec | That CrowdSec | Nothing: add it as its own site |

Our files are named `acquis.d/csm-<name>.yaml`. We never change files we did not make. We show them, and who made them.

## Adding
One page, one question per step. Nothing on the other machine changes before "Protect", except that the helper runs there.

| Step | Asked | Done for the person | Goes on when |
|---|---|---|---|
| Where | Another machine, another Docker host, or this Docker host | | Chosen |
| Connect | One command to run there | One-time code for 10 minutes | The helper or Docker answered |
| Check | Name, proxy, how people come in | Find CrowdSec, proxies and logs; test commands and live bans | One working CrowdSec is chosen |
| Logs | Which of the found logs | Recognise the kind, test 20 lines, name what gets installed | Always. No logs gives a lasting warning |
| Protect | Nothing, or "do this later" | Key, proxy settings with backup, own IP allowed, settings copied | Connected, or put off |
| Done | | A real test ban at every place that blocks | |

**A proxy** for a site you have leaves out Check. **Logs from another server** leave out Check and Protect.

Each finished step is kept. People can leave and come back; an unfinished site is listed as "Not finished" for 7 days, then it and its key are removed.

**An address and a key are not enough** to add a site. A bouncer key only reads bans. Log sources, hub, allowlists and settings need commands on that machine.

## What is blocked
One function, `sites.Protection`, decides. Every page uses it.

| Visitors reach | Blocked when |
|---|---|
| A website, and its proxy is connected | Always: the proxy refuses them |
| A website, and its proxy is not connected | Only if the firewall bouncer is on that same machine **and** people come in directly |
| The same, through Pangolin or Cloudflare Tunnel | **Not blocked.** The firewall sees the tunnel, not the visitor |
| SSH and other ports | The firewall bouncer is installed |

All blocked: "Protected". Some: "Partly protected". None: "Not protected", and it is listed under "Needs you".

- A firewall bouncer for containers also needs the `DOCKER-USER` chain, because Docker passes the normal rules by.
- Through Tailscale the visitors are your own devices. We offer to allow `100.64.0.0/10`.
- Someone on the same home network is never banned by default: private ranges are ignored.

## What can go wrong
Each has a screen: Wireframe menu, "Adding a site".

| Code | When | Can they go on? | Next step offered |
|---|---|---|---|
| `helper_waiting` | Nothing connected yet | no | Help after one minute |
| `code_expired` | 10 minutes are over, or it was used | no | New code |
| `manager_unreachable` | The helper gets no answer from us | no | Address and DNS to check there |
| `helper_version` | Versions differ | no, about a minute | It updates itself |
| `docker_denied` | No Docker socket | no | The full command, or go on without Docker |
| `no_crowdsec` | None found | no | Install it, or share another site's bans |
| `choose_crowdsec` | Two found | no | Choose one |
| `too_old` | Older than the last but one release | no | Update with backup |
| `already_added` | Same CrowdSec as another site | no | Move that site here and keep its history |
| `stream_unreachable` | Commands work, live bans don't | yes | Bans by command, up to 5 minutes later |
| `no_logs` | Nothing found | yes | Add by hand |
| `not_understood` | 0 of 20 lines | yes, it stays off | See lines, choose the kind |
| `log_denied` | No right to read | yes | The one command that gives it |
| `proxy_refused` | The proxy rejects our change | yes | Old file is back; reason shown |
| `proxy_cant_reach` | Proxy and CrowdSec on different networks | yes | What to connect |
| `test_ban_missing` | No block within 30 seconds | yes, as "not connected" | Guided fix |

## Managing
| Tab of "Site settings" | Shows and changes |
|---|---|
| Connection | Name, setup, how it is reached, state, what is blocked, new key, moved to another machine |
| Proxies | Each proxy, where it runs, whether it blocks; add, open, remove |
| Logs | Grouped by machine with who reads them; lines today, how many were understood, silent ones; add, change, remove |
| Servers | Log readers that report here; approve, remove |
| Copy or remove | Copy settings to or from another site, pause, remove |

**Remove** deletes our copy and our own key. CrowdSec, its bans, proxies and logs stay. **Pause** stops our questions, not the protection.

## The UI follows the site
Choosing a site or proxy changes: bouncers, services, log sources, log kinds, files, hub items, WAF and captcha, addresses, terminal targets, who installs updates, and the menu. No page holds the name of a proxy in its own text. `scripts/check-combos.js` builds every page for every combination and fails if it names a proxy, bouncer or address that the site does not have, or if "Protected" is claimed wrongly.

| Choice | Values |
|---|---|
| Setup | Independent, Pangolin with or without tunnels, standalone |
| Proxies | None, one, or two of seven. With Pangolin, one is Traefik |
| CrowdSec | Container here, container on another Docker host, container or package through a helper, package on this machine |
| Last proxy | Same machine or another |
| People come in through | Port, Cloudflare Tunnel, Tailscale, only at home; Pangolin tunnel with that setup |
| Firewall bouncer | Yes or no |
| Docker host | Ordinary or Unraid |
| State | Connected or offline |

Three or more proxies work the same way; the rule looks at each proxy on its own.

## Operations
| Route | Role | |
|---|---|---|
| `GET /sites` | viewer | With protection, state and counts |
| `POST /sites/look` `{reach, address?, helper?}` | admin | 202 and a job. Changes nothing. Answers with what was found |
| `POST /sites` `{look, crowdsec, name, setup, entry, proxies, logs, copy_from?}` | admin | 202 and a job with one result per step. Needs `Idempotency-Key` |
| `GET`, `PATCH`, `DELETE /sites/{site}` | viewer, admin, admin | |
| `POST /sites/{site}/check` | operator | Tests everything again |
| `GET`, `POST /sites/{site}/proxies`, `DELETE …/{id}` | viewer, admin, admin | |
| `GET`, `POST /sites/{site}/sources`, `PATCH`, `DELETE …/{id}` | viewer, admin, admin, admin | |
| `POST /sites/{site}/sources/try` | admin | Tests 20 lines. Saves nothing |
| `GET /sites/{site}/readers`, `POST …/{name}/approve`, `DELETE …/{name}` | viewer, admin, admin | |
| `POST /helpers/codes`, `GET /helpers`, `DELETE /helpers/{id}` | admin | |

## Done when
- [ ] Each combination row above was added from an empty machine in the nightly tests, by the UI
- [ ] Each code in "What can go wrong" was caused on purpose and its next step works
- [ ] A test ban is refused at every place that says "Blocked", and passes where it says "Not blocked"
- [ ] Taking a site away leaves its CrowdSec configuration as it was, except for our own files and key, which are gone
