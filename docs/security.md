# Security

The manager can ban people, change proxy files and use the Docker socket. Whoever controls it controls the server.

| Threat | Answer |
|---|---|
| Someone finds the page | Sign-in is always on. Until the admin exists, only the one-time code from the server log works |
| Guessing passwords | Slow-down per address and account, passkeys, two-step sign-in |
| Another website acts for you | Strict origin check, `SameSite` cookies, no wildcard origins |
| A viewer does more than look | One gate for all routes; each route names its role; each is tested |
| Text becomes a command | No shell. Arguments are a list, user text after `--`, addresses are parsed first |
| A path leaves its folder | Modules name their files. Paths are opened inside a fixed root (`os.Root`) |
| Secrets leak | Encrypted when stored, never sent back, removed from logs and support bundles |
| A stolen helper code | Works once, for 10 minutes; then each side has its own key |
| A proxy or tunnel between manager and helper reads or changes traffic | TLS 1.3 inside the connection, with pinned keys; the code names the manager's key |
| The manager is taken over and misuses helpers | The helper's own file limits services, folders and commands; updates need a release signature |
| A helper asks too much | Fixed operations, its own list of allowed services and folders |
| An investigation leaks or harms | Off at first. Operators start each one. Only public addresses and AS numbers; the container has no open port, no Docker socket and no secrets but its own keys; its text is shown as text |
| An attacker writes instructions for the assistant into a request | The model can only pick from our options. It never unbans or allows, so the worst case is a longer ban, with Undo. Your addresses and allowlists always win |
| You lock yourself out | Your address can't be banned here; `crowdsec-manager reset-admin` on the server |
| A bad dependency | Few of them, pinned, checked in CI |
| A Docker address of another host is open to others | Only private addresses are accepted, the page warns, and a helper is offered first |
| The Docker socket | Works with a restricted socket proxy; the terminal is off on new installs and for admins only |

## Roles
| | Viewer | Operator | Admin |
|---|---|---|---|
| See everything except secrets | yes | yes | yes |
| Ban, unban, allow | | yes | yes |
| Settings, files, people, updates, terminal | | | yes |

A role can apply to all sites or to some.

Activity records who did what, where and when. Records are only added, never changed.

**Today's `main` has no sign-in.** No fixed v2 is planned, so never open its port 8080 to the internet.
