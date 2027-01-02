-- A program of ours on another machine, and the codes that let one in.

CREATE TABLE helper (
  id      INTEGER PRIMARY KEY AUTOINCREMENT, -- a number is never used again, so nothing late reaches another helper
  name    TEXT NOT NULL UNIQUE,
  key     BLOB NOT NULL UNIQUE CONSTRAINT helper_key CHECK (length(key) = 32),  -- its public key
  version TEXT NOT NULL DEFAULT '',          -- of its program; empty until it connects
  made    INTEGER NOT NULL,
  seen    INTEGER                            -- last contact; NULL means never
) STRICT;

CREATE TABLE helper_code (
  hash   BLOB NOT NULL PRIMARY KEY CONSTRAINT helper_code_hash CHECK (length(hash) = 32),  -- SHA-256; the secret is never stored
  who    TEXT NOT NULL,                      -- who asked for it
  name   TEXT NOT NULL,                      -- what the helper will be called
  typed  INTEGER NOT NULL CONSTRAINT helper_code_typed CHECK (typed IN (0,1)),  -- 1: a person chose the name, 0: we did
  ends   INTEGER NOT NULL,
  helper INTEGER REFERENCES helper(id) ON DELETE CASCADE,  -- who used it; NULL means nobody yet
  used   INTEGER CONSTRAINT helper_code_used CHECK ((used IS NULL) = (helper IS NULL))  -- when
) STRICT, WITHOUT ROWID;
CREATE INDEX helper_code_helper ON helper_code(helper);
