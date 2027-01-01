# Setups one UI must handle

How people add and manage them: [sites and logs](sites-and-logs.md). To see any of them on every page: wireframe `#combos`.

Any mix of these, in one manager.

| # | Setup | Example | How you add it | Test that proves it |
|---|---|---|---|---|
| 1 | One CrowdSec, one proxy | Home server with Traefik | Found at first start | Ban is refused at the proxy |
| 2 | One CrowdSec, several proxies | Traefik at home, Nginx on a VPS | Add a proxy | One ban is refused at both |
| 3 | Pangolin with tunnels | Pangolin, Gerbil, Traefik | Found | The real visitor address is in the log |
| 4 | Pangolin without tunnels | Pangolin and Traefik | Found | Same, no Gerbil pages shown |
| 5 | Standalone, no proxy | Mail or SSH server with a firewall bouncer | Helper, or on the machine itself | SSH is refused; proxy pages are hidden |
| 6 | Several separate CrowdSecs | Home, cabin, office, mail | Add a site | A ban on "all" reaches each; same number on two sites stays separate |
| 7 | One central CrowdSec, many log readers | Servers that report to one | Approve a machine | An attack seen on B is refused at A |
| 8 | CrowdSec in Docker, proxy outside | Nginx from the package manager | Helper, then the proxy | Config check and reload run on the machine |
| 9 | CrowdSec outside Docker, proxy inside | Package install with a Caddy container | Helper | `cscli` runs on the machine |
| 10 | Two proxies on different hosts | NPMplus and NPM | Add a proxy to a site | One broken proxy does not hide the other |
| 11 | Behind Cloudflare Tunnel or Tailscale | No open ports | Visitor IPs page | CrowdSec sees the visitor, not the tunnel |
| 12 | Unraid | From a template | Found | Updates point to the Docker tab |

## When something is missing
| Case | What people see |
|---|---|
| A site is offline | Its last data with its age. Bans there keep working. Changes wait |
| A helper has another version | It updates itself to the manager's version, or the site says what to run. Older helpers are not supported |
| A proxy can't do something | The button is not there; the page says why |
| Two people change a file | The second sees both versions |
| The same address is allowed on one site and banned on another | Both are shown with their site |
| A site is removed | Only our copy goes. CrowdSec there keeps running |
