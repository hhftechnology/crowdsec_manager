# CrowdSec Manager

Version 3 is in development on this branch. There is nothing to install from it yet.

## The `:independent` tag retires

Version 3 is one image for every setup, with or without Pangolin. The `:independent` tag gets no version 3.

| If you run | Until version 3 is released | After that |
|---|---|---|
| `hhftechnology/crowdsec-manager:independent` | Stay on it. Do not switch to `latest` yet: today that is version 2 for Pangolin | `hhftechnology/crowdsec-manager:latest` |
| `ghcr.io/hhftechnology/crowdsec_manager:independent` | The same | `ghcr.io/hhftechnology/crowdsec_manager:latest` |

The image names stay the same.

### Moving to version 3, once it is released

Version 3 is a fresh install. It does not read the data of version 2.

1. Stop the old manager. CrowdSec and your proxies keep running and keep blocking.
2. Start version 3 with its own **new** data folder.
3. The log shows a one-time code. Open the page, enter it and create the admin.
4. Confirm the setup, proxies and CrowdSec that were found.

Your bans, allowlists and alerts stay, because CrowdSec holds them. The old manager's own history, statistics, schedules and backups do not move over. To go back, start the old image with the old folder.

## Version 2

The code and installation guide of version 2 are on the [`main` branch](https://github.com/hhftechnology/crowdsec_manager/tree/main).

No further version 2 release is planned, so it gets no security fixes. Version 2.4.1 has no sign-in: never open its port 8080 to the internet.

## Support

[GitHub Issues](https://github.com/hhftechnology/crowdsec_manager/issues) and [Discord](https://discord.gg/HDCt9MjyMJ)

## License

MIT
