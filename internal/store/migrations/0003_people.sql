-- People who sign in, their sessions, and the tokens of programs. No secret is stored:
-- sessions, tokens and codes are kept as their SHA-256, passwords as argon2id.

CREATE TABLE person (
  id       INTEGER PRIMARY KEY,
  name     TEXT NOT NULL UNIQUE COLLATE NOCASE,
  role     INTEGER NOT NULL CONSTRAINT person_role CHECK (role BETWEEN 1 AND 3),  -- 1 viewer, 2 operator, 3 admin
  password TEXT,                             -- NULL: this person can't sign in with a password
  made     INTEGER NOT NULL
) STRICT;

CREATE TABLE session (
  hash   BLOB PRIMARY KEY CONSTRAINT session_hash CHECK (length(hash) = 32),
  person INTEGER NOT NULL REFERENCES person(id) ON DELETE CASCADE,
  made   INTEGER NOT NULL,
  used   INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE INDEX session_person ON session(person);

CREATE TABLE token (
  id        INTEGER PRIMARY KEY,
  hash      BLOB NOT NULL UNIQUE CONSTRAINT token_hash CHECK (length(hash) = 32),
  name      TEXT NOT NULL,
  role      INTEGER NOT NULL CONSTRAINT token_role CHECK (role BETWEEN 1 AND 3),
  by_person INTEGER NOT NULL REFERENCES person(id) ON DELETE CASCADE,  -- it never has more than they have now
  made      INTEGER NOT NULL,
  used      INTEGER                          -- NULL means never
) STRICT;
CREATE INDEX token_by_person ON token(by_person);

-- A code from reset-admin. It sets a new password for that admin, or makes one when person is NULL.
CREATE TABLE admin_code (
  hash   BLOB PRIMARY KEY CONSTRAINT admin_code_hash CHECK (length(hash) = 32),
  person INTEGER REFERENCES person(id) ON DELETE CASCADE,
  ends   INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

-- A browser that signed in as a person before. Its cookie lets it past a slow-down that others caused
-- for that name; it signs nobody in by itself.
CREATE TABLE device (
  hash   BLOB PRIMARY KEY CONSTRAINT device_hash CHECK (length(hash) = 32),
  person INTEGER NOT NULL REFERENCES person(id) ON DELETE CASCADE,
  made   INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE INDEX device_person ON device(person);
