# Data

Example schema, checked with SQLite: [`examples/db/schema.sql`](../examples/db/schema.sql).

- **Everything belongs to a site.** CrowdSec numbers bans per installation, so the key is always site and number.
- **Addresses are bytes.** 4 for IPv4, 16 for IPv6, stored as first and last address. "Is this address banned?" is a range question; always compare the length too.
- **Repeated text is stored once** in `word`: scenarios, hosts, origins.
- **Raw logs stay in their files.** We keep counts per minute, then hour, then day, and the position we read up to.
- **Top lists are limited**, so an attack with a million addresses can't fill the disk.
- **Changes for an offline site wait** with an end time, so a late ban never lasts longer than asked.
- **Secrets** are encrypted with a key kept outside the database file.

| Kept | For |
|---|---|
| Counts per minute | 7 days |
| Counts per hour | 90 days |
| Counts per day | 2 years |
| Activity | 1 year |

v2 databases are not read. Migrations between v3 releases only go forward and make a backup first. A released migration never changes. Going back means the backup and the old image, and that is tested.
