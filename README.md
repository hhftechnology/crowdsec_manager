# CrowdSec Manager

Version 3 is in development on this branch. There is nothing to install from it yet.

## The `:independent` tag retires

Version 3 is one image for every setup, with or without Pangolin. The `:independent` tag gets no version 3.

| If you run | Until version 3 is released | After that |
|---|---|---|
| `hhftechnology/crowdsec-manager:independent` | Stay on it. Do not switch to `latest` yet: today that is version 2 for Pangolin | `hhftechnology/crowdsec-manager:latest` |

The same holds for `ghcr.io/hhftechnology/crowdsec_manager` on GitHub. The image names stay the same. Version 3 is a fresh install with its own new data folder. Your bans and allowlists stay, because CrowdSec holds them ([how to move](docs/release-and-migration.md)).

## Version 2

The code and installation guide of version 2 are on the [`main` branch](https://github.com/hhftechnology/crowdsec_manager/tree/main).

No further version 2 release is planned, so it gets no security fixes. Version 2.4.1 has no sign-in: never open its port 8080 to the internet.

## Support

[GitHub Issues](https://github.com/hhftechnology/crowdsec_manager/issues) and [Discord](https://discord.gg/HDCt9MjyMJ)

## License

MIT
