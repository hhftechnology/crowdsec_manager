package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/mattn/go-sqlite3"
)

var (
	// ErrAdminExists means an admin who can sign in is already there, so a first code does nothing.
	ErrAdminExists = errors.New("an admin already exists")
	// ErrNameTaken means another person already has this name, in any mix of capitals.
	ErrNameTaken = errors.New("another person already has this name")
	// ErrNoPerson means there is no such person, or no such admin.
	ErrNoPerson = errors.New("no such person")
	// ErrNoAdminCode means the reset code is wrong, was used, or ended.
	ErrNoAdminCode = errors.New("no such code")
	// ErrPasswordChanged means the password that was checked is no longer the person's, so no session
	// is made: reset-admin may have run while the check was waiting.
	ErrPasswordChanged = errors.New("the password changed while it was checked; sign in again")
	// ErrNeedName means a new admin is being made, and a name is needed for it.
	ErrNeedName = errors.New("a name is needed for the first admin")
	// ErrNoDevice means the browser is unknown, too old, or its person is gone.
	ErrNoDevice = errors.New("no such device")
	// ErrNoSession means the session is unknown or ended.
	ErrNoSession = errors.New("no such session")
	// ErrNoToken means the token is unknown or was deleted.
	ErrNoToken = errors.New("no such token")
)

// adminRole is the highest role, as the schema numbers them.
const adminRole = 3

// usedEvery is how exact the last use of a session or token is. Writing it on every request
// would make each page view wait for the only writer.
const usedEvery = time.Minute

// Person is someone who signs in. Role is 1 viewer, 2 operator or 3 admin.
type Person struct {
	ID   int64
	Name string
	Role int
	Made time.Time
}

// Token lets a program in with a role of its own, but never more than its maker has now.
// It goes when its maker goes. Its secret is never stored.
type Token struct {
	ID         int64
	Name       string
	Role       int
	ByID       int64  // who made it
	By         string // their name now
	Made, Used time.Time
}

// AddPerson stores someone. An empty password means they can't sign in with one.
func (db *DB) AddPerson(ctx context.Context, p Person, password string) (Person, error) {
	err := db.write.QueryRowContext(ctx, "INSERT INTO person (name, role, password, made) VALUES (?, ?, ?, ?) RETURNING id",
		p.Name, p.Role, nullText(password), p.Made.Unix()).Scan(&p.ID)
	if err != nil {
		return Person{}, fmt.Errorf("add %q to %s: %w", p.Name, db.path, nameTaken(err))
	}
	p.Made = time.Unix(p.Made.Unix(), 0).UTC()
	return p, nil
}

// PersonByName finds someone by name, in any mix of capitals. It returns the stored password hash,
// which is empty when they have none.
func (db *DB) PersonByName(ctx context.Context, name string) (Person, string, error) {
	var p Person
	var made int64
	var password sql.NullString
	err := db.read.QueryRowContext(ctx, "SELECT id, name, role, password, made FROM person WHERE name = ?", name).
		Scan(&p.ID, &p.Name, &p.Role, &password, &made)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNoPerson
	}
	if err != nil {
		return Person{}, "", fmt.Errorf("find a person in %s: %w", db.path, err)
	}
	p.Made = time.Unix(made, 0).UTC()
	return p, password.String, nil
}

// SetRole changes someone's role. Their sessions get it with their next request.
func (db *DB) SetRole(ctx context.Context, id int64, role int) error {
	return db.inTx(ctx, "change a role", func(tx *sql.Tx) error {
		return changedOne(tx.ExecContext(ctx, "UPDATE person SET role = ? WHERE id = ?", role, id))(ErrNoPerson)
	})
}

// HasAdmin tells whether an admin who can sign in with a password exists.
func (db *DB) HasAdmin(ctx context.Context) (bool, error) {
	has, err := hasAdmin(ctx, db.read)
	if err != nil {
		return false, fmt.Errorf("look for an admin in %s: %w", db.path, err)
	}
	return has, nil
}

func hasAdmin(ctx context.Context, from asker) (bool, error) {
	var has bool
	err := from.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM person WHERE role = ? AND password IS NOT NULL)", adminRole).Scan(&has)
	return has, err
}

// ClaimAdmin gives an admin a name and a password, in one step, so only one of many at once can win.
//
// With code nil it is the first code of a server that started without an admin: it fails with
// ErrAdminExists when an admin can sign in. Otherwise code is the SHA-256 of a reset code, which
// must be waiting at the moment at, and is used up. The admin it names gets the password; with
// none named, or none left, a new admin is made. Afterwards no reset code waits.
func (db *DB) ClaimAdmin(ctx context.Context, code []byte, name, password string, at time.Time) (Person, error) {
	var p Person
	err := db.inTx(ctx, "set up an admin", func(tx *sql.Tx) error {
		var target sql.NullInt64
		var err error
		if code == nil {
			target, err = firstAdmin(ctx, tx)
		} else {
			err = tx.QueryRowContext(ctx, "SELECT person FROM admin_code WHERE hash = ? AND ends > ?", code, at.Unix()).Scan(&target)
			if errors.Is(err, sql.ErrNoRows) {
				err = ErrNoAdminCode
			}
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM admin_code"); err != nil {
			return err
		}
		p, err = setAdmin(ctx, tx, target, name, password, at)
		return err
	})
	if err != nil {
		return Person{}, err
	}
	return p, nil
}

// firstAdmin returns the admin without a password that a first code is for, or NULL to make one.
func firstAdmin(ctx context.Context, tx *sql.Tx) (sql.NullInt64, error) {
	var target sql.NullInt64
	has, err := hasAdmin(ctx, tx)
	if err == nil && has {
		err = ErrAdminExists
	}
	if err != nil {
		return target, err
	}
	err = tx.QueryRowContext(ctx, "SELECT min(id) FROM person WHERE role = ?", adminRole).Scan(&target)
	return target, err
}

// setAdmin gives the admin target a new password, or makes a new admin called name. An admin who is
// there keeps their name: a setup can't rename them, or take the name of someone else.
func setAdmin(ctx context.Context, tx *sql.Tx, target sql.NullInt64, name, password string, at time.Time) (Person, error) {
	p := Person{Name: name, Role: adminRole}
	var made int64
	var err error
	switch {
	case target.Valid:
		err = tx.QueryRowContext(ctx, "UPDATE person SET password = ?, role = ? WHERE id = ? RETURNING id, name, made",
			password, adminRole, target.Int64).Scan(&p.ID, &p.Name, &made)
	case name == "":
		return Person{}, ErrNeedName
	default:
		err = tx.QueryRowContext(ctx, "INSERT INTO person (name, role, password, made) VALUES (?, ?, ?, ?) RETURNING id, made",
			name, adminRole, password, at.Unix()).Scan(&p.ID, &made)
	}
	p.Made = time.Unix(made, 0).UTC()
	return p, nameTaken(err)
}

// ResetAdmin is for someone who locked themselves out. It ends every session, takes the password and
// the tokens of the admin called name (or of the first admin, when name is empty), and leaves code, a
// SHA-256, waiting until ends. Other people and their tokens stay. It returns that admin, or a zero Person when
// there is none yet and the code will make one.
func (db *DB) ResetAdmin(ctx context.Context, name string, code []byte, ends time.Time) (Person, error) {
	var p Person
	err := db.inTx(ctx, "reset the admin", func(tx *sql.Tx) error {
		query, args := "SELECT id, name, made FROM person WHERE role = ? ORDER BY id LIMIT 1", []any{adminRole}
		if name != "" {
			query, args = "SELECT id, name, made FROM person WHERE role = ? AND name = ?", []any{adminRole, name}
		}
		var made int64
		err := tx.QueryRowContext(ctx, query, args...).Scan(&p.ID, &p.Name, &made)
		switch {
		case errors.Is(err, sql.ErrNoRows) && name != "":
			return ErrNoPerson
		case errors.Is(err, sql.ErrNoRows):
		case err != nil:
			return err
		default:
			p.Role, p.Made = adminRole, time.Unix(made, 0).UTC()
		}
		for _, step := range []string{"DELETE FROM session", "DELETE FROM admin_code"} {
			if _, err := tx.ExecContext(ctx, step); err != nil {
				return err
			}
		}
		for _, step := range []string{"UPDATE person SET password = NULL WHERE id = ?", "DELETE FROM token WHERE by_person = ?", "DELETE FROM device WHERE person = ?"} {
			if _, err := tx.ExecContext(ctx, step, p.ID); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, "INSERT INTO admin_code (hash, person, ends) VALUES (?, ?, ?)", code, sql.NullInt64{Int64: p.ID, Valid: p.ID != 0}, ends.Unix())
		return err
	})
	if err != nil {
		return Person{}, err
	}
	return p, nil
}

// AdminCodeWaits tells whether a reset code can still be used at the moment now: the one whose
// SHA-256 is code, or any one when code is nil.
func (db *DB) AdminCodeWaits(ctx context.Context, code []byte, now time.Time) (bool, error) {
	var waits bool
	err := db.read.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM admin_code WHERE (?1 IS NULL OR hash = ?1) AND ends > ?2)", code, now.Unix()).Scan(&waits)
	if err != nil {
		return false, fmt.Errorf("look for a reset code in %s: %w", db.path, err)
	}
	return waits, nil
}

// AddSession stores the SHA-256 of a new session for a person, in the same step as it makes sure
// that password, the hash that was checked, is still theirs. Otherwise it is ErrPasswordChanged.
func (db *DB) AddSession(ctx context.Context, hash []byte, person int64, password string, at time.Time) error {
	err := db.inTx(ctx, "add a session", func(tx *sql.Tx) error {
		return changedOne(tx.ExecContext(ctx, "INSERT INTO session (hash, person, made, used) SELECT ?, id, ?, ? FROM person WHERE id = ? AND password = ?",
			hash, at.Unix(), at.Unix(), person, password))(ErrPasswordChanged)
	})
	if err != nil {
		return err
	}
	return nil
}

// SessionOf returns the person of a session, with the role they have now, and notes the use.
// A session last used before unusedSince or made before madeSince has ended: it is deleted,
// and the answer is ErrNoSession.
func (db *DB) SessionOf(ctx context.Context, hash []byte, now, unusedSince, madeSince time.Time) (Person, error) {
	var p Person
	var made, used, personMade int64
	err := db.read.QueryRowContext(ctx, `SELECT s.made, s.used, p.id, p.name, p.role, p.made FROM session s JOIN person p ON p.id = s.person WHERE s.hash = ?`, hash).
		Scan(&made, &used, &p.ID, &p.Name, &p.Role, &personMade)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return Person{}, ErrNoSession
	case err != nil:
		return Person{}, fmt.Errorf("find a session in %s: %w", db.path, err)
	case used < unusedSince.Unix() || made < madeSince.Unix():
		return Person{}, errors.Join(ErrNoSession, db.DeleteSession(ctx, hash))
	case now.Unix()-used >= int64(usedEvery/time.Second):
		if _, err := db.write.ExecContext(ctx, "UPDATE session SET used = ? WHERE hash = ?", now.Unix(), hash); err != nil {
			return Person{}, fmt.Errorf("note the use of a session in %s: %w", db.path, err)
		}
	}
	p.Made = time.Unix(personMade, 0).UTC()
	return p, nil
}

// DeleteSession ends one session. One that is already gone is no error.
func (db *DB) DeleteSession(ctx context.Context, hash []byte) error {
	if _, err := db.write.ExecContext(ctx, "DELETE FROM session WHERE hash = ?", hash); err != nil {
		return fmt.Errorf("end a session in %s: %w", db.path, err)
	}
	return nil
}

// mostDevices is how many browsers a person is known on. The oldest go first.
const mostDevices = 20

// AddDevice notes, by the SHA-256 of its cookie, a browser on which person signed in.
func (db *DB) AddDevice(ctx context.Context, hash []byte, person int64, at time.Time) error {
	return db.inTx(ctx, "note a browser", func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO device (hash, person, made) VALUES (?, ?, ?)", hash, person, at.Unix()); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "DELETE FROM device WHERE person = ?1 AND hash NOT IN (SELECT hash FROM device WHERE person = ?1 ORDER BY made DESC, hash LIMIT ?2)",
			person, mostDevices)
		return err
	})
}

// DeleteDevice forgets a browser. One that is already gone is no error.
func (db *DB) DeleteDevice(ctx context.Context, hash []byte) error {
	if _, err := db.write.ExecContext(ctx, "DELETE FROM device WHERE hash = ?", hash); err != nil {
		return fmt.Errorf("forget a browser in %s: %w", db.path, err)
	}
	return nil
}

// DeviceOf returns the person whose browser has this cookie, if it was noted since since.
func (db *DB) DeviceOf(ctx context.Context, hash []byte, since time.Time) (int64, error) {
	var person int64
	err := db.read.QueryRowContext(ctx, "SELECT person FROM device WHERE hash = ? AND made >= ?", hash, since.Unix()).Scan(&person)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNoDevice
	}
	if err != nil {
		return 0, fmt.Errorf("find a browser in %s: %w", db.path, err)
	}
	return person, nil
}

// DeleteOldSessions deletes the sessions that have ended, as SessionOf decides it.
func (db *DB) DeleteOldSessions(ctx context.Context, unusedSince, madeSince time.Time) error {
	if _, err := db.write.ExecContext(ctx, "DELETE FROM session WHERE used < ? OR made < ?", unusedSince.Unix(), madeSince.Unix()); err != nil {
		return fmt.Errorf("delete ended sessions in %s: %w", db.path, err)
	}
	return nil
}

// AddToken stores a token by the SHA-256 of its secret. ID, By and Used in t are ignored.
func (db *DB) AddToken(ctx context.Context, hash []byte, t Token) (Token, error) {
	err := db.write.QueryRowContext(ctx, "INSERT INTO token (hash, name, role, by_person, made) VALUES (?, ?, ?, ?, ?) RETURNING id, (SELECT name FROM person WHERE id = ?)",
		hash, t.Name, t.Role, t.ByID, t.Made.Unix(), t.ByID).Scan(&t.ID, &t.By)
	if err != nil {
		return Token{}, fmt.Errorf("add token %q to %s: %w", t.Name, db.path, err)
	}
	t.Made, t.Used = time.Unix(t.Made.Unix(), 0).UTC(), time.Time{}
	return t, nil
}

// Tokens lists at most limit tokens with a number above after, in the order they were made.
func (db *DB) Tokens(ctx context.Context, after int64, limit int) ([]Token, error) {
	rows, err := db.read.QueryContext(ctx, tokenColumns+" WHERE t.id > ? ORDER BY t.id LIMIT ?", after, limit)
	if err != nil {
		return nil, fmt.Errorf("list tokens in %s: %w", db.path, err)
	}
	defer func() { _ = rows.Close() }()
	var tokens []Token
	for rows.Next() {
		t, err := scanToken(rows)
		if err != nil {
			return nil, fmt.Errorf("list tokens in %s: %w", db.path, err)
		}
		tokens = append(tokens, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list tokens in %s: %w", db.path, err)
	}
	return tokens, nil
}

// TokenOf returns the token whose secret has this SHA-256, and notes the use.
func (db *DB) TokenOf(ctx context.Context, hash []byte, now time.Time) (Token, error) {
	t, err := scanToken(db.read.QueryRowContext(ctx, tokenColumns+" WHERE t.hash = ?", hash))
	if errors.Is(err, sql.ErrNoRows) {
		return Token{}, ErrNoToken
	}
	if err != nil {
		return Token{}, fmt.Errorf("find a token in %s: %w", db.path, err)
	}
	if t.Used.IsZero() || now.Sub(t.Used) >= usedEvery {
		if _, err := db.write.ExecContext(ctx, "UPDATE token SET used = ? WHERE id = ?", now.Unix(), t.ID); err != nil {
			return Token{}, fmt.Errorf("note the use of a token in %s: %w", db.path, err)
		}
	}
	return t, nil
}

// DeleteToken deletes a token. Programs that use it are refused from their next request.
func (db *DB) DeleteToken(ctx context.Context, id int64) error {
	return db.inTx(ctx, "delete a token", func(tx *sql.Tx) error {
		return changedOne(tx.ExecContext(ctx, "DELETE FROM token WHERE id = ?", id))(ErrNoToken)
	})
}

// tokenColumns reads a token with its maker. Its role is the lower of its own and its maker's.
//
//nolint:gosec // G101: a query; tokens are stored only as their SHA-256
const tokenColumns = "SELECT t.id, t.name, min(t.role, p.role), p.id, p.name, t.made, t.used FROM token t JOIN person p ON p.id = t.by_person"

type scanner interface{ Scan(dest ...any) error }

func scanToken(row scanner) (Token, error) {
	var t Token
	var made int64
	var used sql.NullInt64
	if err := row.Scan(&t.ID, &t.Name, &t.Role, &t.ByID, &t.By, &made, &used); err != nil {
		return Token{}, err
	}
	t.Made, t.Used = time.Unix(made, 0).UTC(), moment(used)
	return t, nil
}

// changedOne turns a result that changed no row into missing.
func changedOne(res sql.Result, err error) func(missing error) error {
	return func(missing error) error {
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err == nil && n == 0 {
			err = missing
		}
		return err
	}
}

func nameTaken(err error) error {
	if e, ok := errors.AsType[sqlite3.Error](err); ok && e.ExtendedCode == sqlite3.ErrConstraintUnique {
		return ErrNameTaken // the name is the only unique column of a person
	}
	return err
}

func nullText(s string) sql.NullString { return sql.NullString{String: s, Valid: s != ""} }
