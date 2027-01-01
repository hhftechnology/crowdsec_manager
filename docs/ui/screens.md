# Screens

_Made by `scripts/make-ui-docs.js` from the wireframes. Don't edit by hand._

104 features on 34 screens. Open `wireframes/index.html#<name>` to see one.

## Overview

### Overview
`#home` · one site or all sites

**Shows:** Problems that need you, each with one action; Key numbers, trend and recent attacks; All sites together, or one site; Search everything with Ctrl K; Close the menu to icons, or hide it on a phone; Version in the menu, with a sign when an update is ready; Documentation, source code and forum in the menu; Versions of every site, copied in one press.

**Why it is built this way**
- Hick: one decision first. Only problems you can act on appear in "Needs you", each with one button.
- Von Restorff: the single primary button stands out because nothing else competes with it.
- Serial position: the most important block is first, recent activity is last.
- Doherty: this page loads from our own database, so it never waits for CrowdSec.
- Serial position: in the menu, documents and version sit last. Always in the same place, never in the way. An update shows a word, not only a colour.
- Jakob: the Project links and the closed menu look and work as in Middleware Manager.
- Fitts: close the menu with its button or Ctrl B and get the space for tables and maps. Your choice is remembered.

### Attack map
`#globe` · one site or all sites

**Shows:** Globe and flat map: countries, hotspots, paths; Replay the week on the map; Act on a country.

**Why it is built this way**
- Jakob: drag to turn, scroll buttons to zoom and click a country, like every map people already know.
- Fitts: playback and zoom sit at the edges with 32px or larger targets.
- Tesler: we only show countries, because IP locations are too rough for streets.
- Everything here is also a table, for keyboard and screen-reader users.

## Threats

### Alerts
`#alerts` · one site or all sites

**Shows:** Search, filter and inspect alerts; Why an alert fired; Delete alerts.

**Why it is built this way**
- Jakob: search on top, rows below, details beside the list, as in any mail app.
- Progressive disclosure: the row says what happened in plain words; rule names and raw log lines are in the panel.
- Miller: five facts per row, no more.

### Bans
`#decisions` · one site or all sites

**Shows:** Ban, captcha or throttle an IP, range, country or network; Choose which sites a ban applies to; Unban with undo; Bulk ban and unban; Import and export bans; Ban history and ban again; Repeat offenders.

**Why it is built this way**
- Undo beats confirm: unbanning happens at once and offers Undo.
- Peak-end: every ban ends with a clear message saying when it reaches the proxy.
- Error prevention: you cannot ban yourself, your proxy or an allowlisted range. The form explains why.

### IP lookup
`#lookup` · one site or all sites

**Shows:** IP lookup with CTI reputation; Investigate: owner, network, route, reputation, open ports; Abuse contact and a ready report.

**Why it is built this way**
- Recognition over recall: recent lookups are one click away.
- Proximity: the verdict, the reasons and the actions sit together.
- Progressive disclosure: an investigation starts only when asked for, because it tells other services which address you are looking at.
- Honest feedback: it says which services did not answer. A missing answer never looks like a clean one.

### Reports
`#reports` · one site or all sites

**Shows:** Reports for attacks and bans; Export as CSV or JSON.

**Why it is built this way**
- A sentence first, then numbers, then charts: readers get the answer before the evidence.
- Calm charts: one area and plain bars, no dual axes and no rows of thin bars.

## Protection

### Allowlists
`#allowlists` · one site or all sites

**Shows:** Create allowlists, with expiry; Allow my current IP; Check an IP; Console-managed allowlists.

**Why it is built this way**
- Goal gradient: one tap allows the address you are using now, the most common need.
- Mental model: one place answers "is this IP allowed?" across CrowdSec and the proxy.

### Blocklists
`#blocklists` · one site or all sites

**Shows:** Blocklists from paste, file or link; Scheduled blocklist updates; Community blocklist status.

**Why it is built this way**
- Hick: three ways to add a list (paste, file, link), with the usual one chosen for you.
- Feedback: each list shows its age, so a list that stopped updating is obvious.

### Hub
`#hub` · one site; compares sites under All sites

**Shows:** Collections, parsers, scenarios, postoverflows, contexts, WAF items; Install, update and remove; Your own hub items; Recommendations for running services.

**Why it is built this way**
- Hick: starts with a recommendation for your services, so nobody faces 400 items at once.
- Similarity: every type of item uses the same row and buttons.
- Progressive disclosure: collections first, since they bring everything else with them.

### WAF
`#waf` · one proxy of one site; compares sites under All sites

**Shows:** WAF status, rules, per-site switch; WAF exceptions and test mode; Blocked requests.

**Why it is built this way**
- Error prevention: new rules start in test mode, so they cannot break a site on day one.
- Tesler: we write the proxy config; you only choose how strict to be.

### Captcha
`#captcha` · one proxy of one site; compares sites under All sites

**Shows:** Captcha provider, keys and test; Captcha and ban page preview.

**Why it is built this way**
- Live preview: you see what visitors see before turning it on.
- Error prevention: keys are tested before they are saved.

### Response rules
`#rules` · one site; compares sites under All sites

**Shows:** Test mode (simulation); Response rules (profiles).

**Why it is built this way**
- Natural language: each rule reads as a sentence, "when this happens, do that".
- Serial position: rules run from top to bottom, and the page says so.
- Tesler: YAML stays available for experts but is never required.

### Assistant
`#assistant` · one site or all sites

**Shows:** Second opinion on alerts and ban length; Off, suggest or auto for each task; Everything done alone is listed and can be undone; Four services: Cloudflare, vLLM Semantic Router, Jev, your own server; A caution notice to read and tick before each service; Stops at the free amount or at your own limit; Find the fix for a problem.

**Why it is built this way**
- Human control: it starts with suggestions. Auto unlocks per task, only after people agreed with it often enough.
- Reversible actions: everything it does alone has Undo, and it stops after 20 actions an hour.
- Hick: four services, each with one line and its cost. The details and the caution come after you pick one.
- Informed consent: a service starts only after its caution notice is read and ticked. The notice stays visible while the service is in use.
- Honest feedback: each answer says how sure it is and which facts it saw.

### Notifications
`#notify` · one site or all sites

**Shows:** Discord, Telegram, ntfy, Gotify, Slack, email, HTTP, Splunk, Sentinel, file; Test and send again; Delivery history.

**Why it is built this way**
- Jakob: pick an app by its name, paste a link, send a test. The same three steps everywhere.
- Feedback: the last delivery is shown, so silent failures cannot hide.

## Proxy

### Connection
`#proxy` · one proxy of one site; compares sites under All sites

**Shows:** Traefik, Nginx, NPM, NPMplus, Nginx UI, Caddy, CaddyUI; Several proxies per CrowdSec; Honest capability report; Guided bouncer setup.

**Why it is built this way**
- Honesty: three states only, works, needs setup or not possible, always with the reason.
- Consistency: every proxy uses this same page; only the content changes.
- Try it: switch the proxy in the Wireframe menu.

### Traffic
`#traffic` · one proxy of one site; compares sites under All sites

**Shows:** Traffic, visitors, answers, routes.

**Why it is built this way**
- Drill down: every bar opens the matching log lines.
- Doherty: counts are prepared as logs arrive, so even millions of lines open quickly.

### Visitor IPs
`#trusted` · one proxy of one site; compares sites under All sites

**Shows:** Trusted proxies, Cloudflare, tunnels.

**Why it is built this way**
- Error prevention: the live test shows which IP CrowdSec sees, before a wrong setting bans your tunnel.
- Recognition over recall: known services are switches, not ranges to remember.

### Files
`#files` · one proxy of one site; compares sites under All sites

**Shows:** Edit files with check, compare, backup and rollback; File versions.

**Why it is built this way**
- Error prevention: check, compare, back up, save, reload, test, and go back by itself if anything fails.
- Honesty: files owned by another tool are read-only here and say who owns them.

## Logs

### Live logs
`#logs` · one proxy of one site; compares sites under All sites

**Shows:** Live logs with filters and pause; Ban or explain from a log line; Service logs and download.

**Why it is built this way**
- Jakob: new lines arrive at the bottom and scrolling up pauses, like a terminal.
- Doherty: only the lines on screen are drawn, so a busy server stays smooth.
- Proximity: ban or explain a line right where you read it.

### Explain a log line
`#explain` · one site; compares sites under All sites

**Shows:** Explain a log line.

**Why it is built this way**
- Visible steps: you can see where a line stopped, not just that it failed.
- Recognition over recall: start from an example or from any line in Live logs.

### Log sources
`#sources` · one site; compares sites under All sites

**Shows:** Log sources (acquisition); Logs grouped by machine, with who reads them; Silent source warnings; How long to keep logs.

**Why it is built this way**
- Feedback: a source with no lines is flagged, because silence here means no protection.
- Tesler: we suggest sources from what is running on your host.

## System

### Health
`#health` · one site; compares sites under All sites

**Shows:** Services: start, stop, restart; CrowdSec metrics; Prometheus address; Full check and support bundle.

**Why it is built this way**
- Plain language: problems say what is wrong and what to press, not an error code.
- Error prevention: stopping a service tells you what it will break first.

### Sites
`#sites` · one site or all sites

**Shows:** Many CrowdSecs in one UI; Standalone server with no proxy; How everything connects; Supported setups; Helpers for other machines; Copy settings between sites.

**Why it is built this way**
- Mental model: a site is one CrowdSec, and its proxies hang below it. The same words are used everywhere.
- Hick: with one site, the site switcher stays hidden.
- Goal gradient: pairing a helper is one command and one code.

### Site settings
`#manage` · one site; compares sites under All sites

**Shows:** What is really blocked, per proxy and port; Install the firewall bouncer; Manage one site: connection, proxies, logs, servers; Pause, copy or remove a site.

**Why it is built this way**
- Mental model: one site, one place. Its connection, proxies, logs and servers are tabs of the same page.
- Error prevention: removing a site removes only our copy. CrowdSec there keeps running, and we say so first.
- Consistency: the same Add flow opens from every tab, already filled in for this site.

### CrowdSec
`#crowdsec` · one site; compares sites under All sites

**Shows:** Bouncers and machines: add, approve, remove, clean up; Console connection and sharing; CTI key; Settings check, changed files, accept or restore; Alert context; Keep or remove old alerts.

**Why it is built this way**
- Chunking: three short tabs in place of one long settings page.
- Feedback: connections that went quiet are marked and can be cleaned up together.

### Backups
`#backups` · one site; compares sites under All sites

**Shows:** Backups: schedule, restore, upload.

**Why it is built this way**
- Peak-end: restoring ends with a clear list of what came back.
- Error prevention: you see what will change before anything is restored, and a fresh backup is made first.

### Updates
`#updates` · one site; compares sites under All sites

**Shows:** Updates with automatic rollback.

**Why it is built this way**
- Error prevention: back up, update, test, and go back automatically if something fails.
- Honesty: where your platform owns updates, we show the steps and do not pretend to do it.

### People and access
`#people` · one site or all sites

**Shows:** People, roles and activity; Devices, keys and app pairing.

**Why it is built this way**
- Hick: three roles, each explained in one line.
- Error prevention: the last admin cannot be removed.

### Terminal
`#terminal` · one site; compares sites under All sites

**Shows:** Terminal.

**Why it is built this way**
- Error prevention: off by default, admins only, and every session is recorded in Activity.

## Outside the menu

### Preferences
`#prefs` · one site or all sites

**Shows:** Theme, language and time zone.

**Why it is built this way**
- These save at once, so there is no Save button to forget.

### Setup
`#setup` · one site or all sites

**Shows:** First-run setup; Pangolin with and without tunnels.

**Why it is built this way**
- Goal gradient: steps show how close you are, and the first is done for you.
- Tesler: we detect your setup; you only confirm it.
- Zeigarnik: you can stop, and setup continues where you left it.
- Hick: one question per step, with the likely answer chosen.

### Sign in
`#login` · one site or all sites

**Shows:** Sign in, passkey, two-step, OIDC.

**Why it is built this way**
- Jakob: an ordinary sign-in page.
- Error messages never reveal whether a name exists.

### Add
`#add` · one site or all sites

**Shows:** Add another CrowdSec, step by step; What can go wrong while adding, with the next step; Add a proxy to a site; Add logs from a server without CrowdSec.

**Why it is built this way**
- Hick: one question per step. You choose what you want, not how it is built.
- Tesler: CrowdSec, proxies and logs are found for you; you tick what you want.
- Goal gradient: six short steps, and you can stop after any of them. What is connected stays connected.
- Feedback: every step is tested before the next one, with the real answer shown.

### Every combination
`#combos` · one site or all sites

**Shows:** Every combination of setup, proxy, machine and entrance.

**Why it is built this way**
- This page is for review only. It is not part of the product.
- One rule decides what is blocked. The same rule is used by every page and tested for every combination.
