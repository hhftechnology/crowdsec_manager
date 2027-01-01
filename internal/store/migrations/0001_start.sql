-- The first version of the database. Everything belongs to a site. Text that repeats is stored once.
-- Times are seconds since 1970. Addresses are 4 or 16 bytes, so ranges compare correctly.

CREATE TABLE site (
  id     INTEGER PRIMARY KEY AUTOINCREMENT,  -- a number is never used again, so nothing late reaches another site
  slug   TEXT NOT NULL UNIQUE,               -- used in API addresses
  name   TEXT NOT NULL,
  setup  TEXT NOT NULL CONSTRAINT site_setup CHECK (setup IN ('independent','pangolin','pangolin_tunnel','standalone')),
  reach  TEXT NOT NULL CONSTRAINT site_reach CHECK (reach IN ('docker','local','helper')),
  package INTEGER NOT NULL DEFAULT 0 CONSTRAINT site_package CHECK (package IN (0,1)),  -- 1: CrowdSec is a system package, 0: a container
  entry  TEXT NOT NULL DEFAULT 'port' CONSTRAINT site_entry CHECK (entry IN ('port','pangolin','cloudflare','tailscale','home')),
  paused INTEGER NOT NULL DEFAULT 0 CONSTRAINT site_paused CHECK (paused IN (0,1)),
  seen   INTEGER                             -- last contact; NULL means never
) STRICT;

-- A machine that reads logs and reports to this site. The site's own machine is one too.
CREATE TABLE reader (
  id       INTEGER PRIMARY KEY,
  site     INTEGER NOT NULL REFERENCES site(id) ON DELETE CASCADE,
  name     TEXT NOT NULL,                    -- its name in `cscli machines list`
  reach    TEXT NOT NULL CONSTRAINT reader_reach CHECK (reach IN ('docker','local','helper','none')),  -- none: we only see that it reports
  approved INTEGER NOT NULL DEFAULT 0,
  seen     INTEGER,
  UNIQUE (site, name)
) STRICT;

-- A log that CrowdSec reads. The log itself never comes here.
CREATE TABLE source (
  id         INTEGER PRIMARY KEY,
  reader     INTEGER NOT NULL REFERENCES reader(id) ON DELETE CASCADE,
  proxy      INTEGER REFERENCES proxy(id) ON DELETE CASCADE,  -- NULL: not a proxy's log
  kind       TEXT NOT NULL CONSTRAINT source_kind CHECK (kind IN ('file','docker','journal','syslog','waf','other')),
  place      TEXT NOT NULL,                  -- path, container or unit
  type       TEXT NOT NULL,                  -- CrowdSec's label, for example nginx
  read       INTEGER NOT NULL DEFAULT 0,     -- lines since midnight
  understood INTEGER NOT NULL DEFAULT 0,
  last       INTEGER,                        -- time of the last line; NULL means never
  UNIQUE (reader, kind, place)
) STRICT;

CREATE TABLE proxy (
  id    INTEGER PRIMARY KEY,
  site  INTEGER NOT NULL REFERENCES site(id) ON DELETE CASCADE,
  kind  TEXT NOT NULL,
  reach TEXT NOT NULL CONSTRAINT proxy_reach CHECK (reach IN ('docker','local','helper')),
  blocks INTEGER NOT NULL DEFAULT 0 CONSTRAINT proxy_blocks CHECK (blocks IN (0,1)),  -- a test ban reached it
  conf  TEXT NOT NULL DEFAULT '{}'           -- module settings; secrets are encrypted elsewhere
) STRICT;
CREATE INDEX proxy_site ON proxy(site);

CREATE TABLE word (id INTEGER PRIMARY KEY, text TEXT NOT NULL UNIQUE) STRICT;

CREATE TABLE decision (
  site    INTEGER NOT NULL REFERENCES site(id) ON DELETE CASCADE,
  id      INTEGER NOT NULL,                  -- CrowdSec's own number, unique per site only
  scope   INTEGER NOT NULL,                  -- 1 ip, 2 range, 3 country, 4 as
  first   BLOB,                              -- first and last address of the range
  last    BLOB,
  value   TEXT,                              -- only for country and as
  action  INTEGER NOT NULL REFERENCES word(id),
  reason  INTEGER NOT NULL REFERENCES word(id),
  origin  INTEGER NOT NULL REFERENCES word(id),
  ends    INTEGER NOT NULL,
  sync    INTEGER NOT NULL,                  -- number of the full answer that last contained it
  PRIMARY KEY (site, id)
) STRICT, WITHOUT ROWID;
CREATE INDEX decision_addr ON decision(first, last);
CREATE INDEX decision_ends ON decision(site, ends);

CREATE TABLE traffic_minute (
  proxy  INTEGER NOT NULL REFERENCES proxy(id) ON DELETE CASCADE,
  minute INTEGER NOT NULL,
  host   INTEGER NOT NULL REFERENCES word(id),
  addr   BLOB NOT NULL,
  status INTEGER NOT NULL,                   -- 2, 3, 4 or 5
  hits   INTEGER NOT NULL,
  PRIMARY KEY (proxy, minute, host, addr, status)
) STRICT, WITHOUT ROWID;

CREATE TABLE log_position (
  proxy INTEGER NOT NULL REFERENCES proxy(id) ON DELETE CASCADE,
  file  TEXT NOT NULL,
  inode INTEGER NOT NULL,                    -- changes when the log is rotated
  pos   INTEGER NOT NULL,
  PRIMARY KEY (proxy, file)
) STRICT, WITHOUT ROWID;

CREATE TABLE waiting_change (                -- changes for a site that is offline
  id    INTEGER PRIMARY KEY,
  site  INTEGER NOT NULL REFERENCES site(id) ON DELETE CASCADE,
  who   TEXT NOT NULL,
  made  INTEGER NOT NULL,
  ends  INTEGER NOT NULL,                    -- a late ban must not outlive what was asked
  what  TEXT NOT NULL
) STRICT;

CREATE TABLE activity (
  id   INTEGER PRIMARY KEY,
  site INTEGER REFERENCES site(id) ON DELETE SET NULL,
  at   INTEGER NOT NULL, who TEXT NOT NULL, what TEXT NOT NULL
) STRICT;
