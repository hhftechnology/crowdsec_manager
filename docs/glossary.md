# Words we use

Use the left column in the UI and in code. The right column is what CrowdSec or others call it.

| We say | Means | Also called |
|---|---|---|
| Site | One CrowdSec with its proxies | instance, LAPI |
| Ban | Nobody from this address gets in | decision |
| Alert | CrowdSec saw an attack | alert |
| Attack type | What kind | scenario |
| Response rule | What to do after an attack | profile |
| Test mode | Record, but don't ban | simulation |
| Log source | Where CrowdSec reads | acquisition |
| Bouncer | Enforces bans in a proxy or firewall | remediation component |
| Machine | A server that reads logs and reports | log processor, agent |
| Hub item | Something that detects or understands logs | collection, parser, scenario ... |
| WAF | Blocks harmful requests by their content | AppSec |
| Helper | Our program on another machine | agent (we avoid this word) |
| Visitor IPs | Seeing the real address behind a tunnel | trusted proxies, forwarded headers |
| Module | Our code for one proxy | adapter |
