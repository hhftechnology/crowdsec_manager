package store

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/base32"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// keepCodes is how long an expired code stays known, so that a late helper hears that it expired.
const keepCodes = 24 * time.Hour

var (
	// ErrNoHelper means there is no helper with this name, number or ID.
	ErrNoHelper = errors.New("no such helper")
	// ErrHelperNameTaken means a helper already has this name.
	ErrHelperNameTaken = errors.New("a helper already has this name; choose another one, or remove that helper first")
	// ErrNoCode means the code was never made here, was replaced or cleaned up, or its helper was removed.
	ErrNoCode = errors.New("the manager does not know this code; was it replaced by a newer one, or was its helper removed? Make a new one on the manager with: crowdsec-manager helper code")
	// ErrCodeUsed means another helper has used the code.
	ErrCodeUsed = errors.New("another helper has used this code already; make a new one on the manager with: crowdsec-manager helper code. If that was not you, also remove that helper there: crowdsec-manager helper list shows it")
	// ErrCodeExpired means nobody used the code in time.
	ErrCodeExpired = errors.New("this code has expired; make a new one on the manager with: crowdsec-manager helper code")
)

// Helper is our program on another machine.
type Helper struct {
	ID         int64
	Name       string
	Key        ed25519.PublicKey
	Version    string    // empty until it connects
	Made, Seen time.Time // in whole seconds; a zero Seen means never
}

// HelperID is what a helper calls itself when it connects. It is made from its public key, so giving the
// helper another name breaks nothing. It proves nothing either.
func HelperID(key ed25519.PublicKey) string {
	sum := sha256.Sum256(key)
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:len(sum)/2]))
}

// AddCode stores the hash of a new code that ends at ends, and returns the name its helper will get.
// Without a name it takes the first free one of helper-1, helper-2 and so on. An unused code for the
// same name is replaced: whoever asks again has lost the first.
func (db *DB) AddCode(ctx context.Context, hash [32]byte, who, name string, now, ends time.Time) (string, error) {
	err := db.inTx(ctx, "store a pairing code", func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "DELETE FROM helper_code WHERE helper IS NULL AND (ends <= ? OR name = ?)",
			now.Add(-keepCodes).Unix(), name); err != nil {
			return err
		}
		typed := name != ""
		if err := freeName(ctx, tx, &name); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO helper_code (hash, who, name, typed, ends) VALUES (?, ?, ?, ?, ?)", hash[:], who, name, typed, ends.Unix())
		return err
	})
	return name, err
}

// freeName checks the name, or fills in the first free one if it is empty.
func freeName(ctx context.Context, tx *sql.Tx, name *string) error {
	taken := func(name string) (is bool, err error) {
		err = tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM helper WHERE name = ?1)
			OR EXISTS (SELECT 1 FROM helper_code WHERE name = ?1 AND helper IS NULL)`, name).Scan(&is)
		return is, err
	}
	if *name != "" {
		is, err := taken(*name)
		if err == nil && is {
			err = ErrHelperNameTaken
		}
		return err
	}
	for n := 1; ; n++ {
		*name = "helper-" + strconv.Itoa(n)
		if is, err := taken(*name); err != nil || !is {
			return err
		}
	}
}

// CodeWaiting says whether a helper could pair now: a code is waiting, or one was used by a helper that has not
// connected since. That helper may not have got our answer, and then it asks again. A contact in the same second
// counts as before, because shutting out a helper is worse than asking one caller too many.
func (db *DB) CodeWaiting(ctx context.Context, now time.Time) (bool, error) {
	var waiting bool
	err := db.read.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM helper_code c LEFT JOIN helper h ON h.id = c.helper
		WHERE c.ends > CASE WHEN c.helper IS NULL THEN ?1 ELSE ?2 END AND (h.seen IS NULL OR h.seen <= c.used))`,
		now.Unix(), now.Add(-keepCodes).Unix()).Scan(&waiting)
	if err != nil {
		return false, fmt.Errorf("look for pairing codes in %s: %w", db.path, err)
	}
	return waiting, nil
}

// UseCode lets the helper with this key in, and marks the code as used. Both happen or neither.
// The same key with the same code gets the same answer again, however late, so a lost answer does no harm.
// A helper that we know already keeps its number, and its name too unless a person typed one for the new code.
// before is how we knew it, or empty. A code that is refused costs one look: writers do not wait for guesses.
func (db *DB) UseCode(ctx context.Context, hash [32]byte, key ed25519.PublicKey, now time.Time) (h, before Helper, err error) {
	code, err := findCode(ctx, db.read, hash, key, now)
	if err != nil {
		return Helper{}, Helper{}, fmt.Errorf("look for a pairing code in %s: %w", db.path, err)
	}
	if code.user.ID != 0 {
		return code.user, code.user, nil
	}
	err = db.inTx(ctx, "pair a helper", func(tx *sql.Tx) error {
		code, err := findCode(ctx, tx, hash, key, now) // again: another helper may have been faster
		if err != nil {
			return err
		}
		if code.user.ID != 0 {
			h, before = code.user, code.user
			return nil
		}
		before, err = scanHelper(tx.QueryRowContext(ctx, selectHelpers+" WHERE key = ?", []byte(key)))
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		h, err = scanHelper(tx.QueryRowContext(ctx, `INSERT INTO helper (name, key, made) VALUES (?1, ?2, ?3)
			ON CONFLICT (key) DO UPDATE SET name = iif(?4, excluded.name, name) RETURNING `+helperColumns, code.name, []byte(key), now.Unix(), code.typed))
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "UPDATE helper_code SET helper = ?, used = ? WHERE hash = ?", h.ID, now.Unix(), hash[:])
		return err
	})
	if err != nil {
		return Helper{}, Helper{}, err
	}
	return h, before, nil
}

type pairingCode struct {
	name  string
	typed bool
	user  Helper // who used it already, with the same key; empty if nobody did
}

// findCode finds a code that this key may use, or may have used before.
func findCode(ctx context.Context, from asker, hash [32]byte, key ed25519.PublicKey, now time.Time) (c pairingCode, err error) {
	var ends int64
	var usedBy sql.NullInt64
	err = from.QueryRowContext(ctx, "SELECT name, typed, ends, helper FROM helper_code WHERE hash = ?", hash[:]).Scan(&c.name, &c.typed, &ends, &usedBy)
	if err == nil && usedBy.Valid {
		c.user, err = scanHelper(from.QueryRowContext(ctx, selectHelpers+" WHERE id = ?", usedBy.Int64))
	}
	switch {
	case errors.Is(err, sql.ErrNoRows): // no code, or its helper was removed just now
		return c, ErrNoCode
	case err != nil:
		return c, err
	case usedBy.Valid && !c.user.Key.Equal(key):
		return c, ErrCodeUsed
	case !usedBy.Valid && now.Unix() >= ends:
		return c, ErrCodeExpired
	}
	return c, nil
}

const (
	helperColumns = "id, name, key, version, made, seen"
	selectHelpers = "SELECT " + helperColumns + " FROM helper"
)

func scanHelper(row interface{ Scan(...any) error }) (Helper, error) {
	var h Helper
	var key []byte
	var made, seen sql.NullInt64
	if err := row.Scan(&h.ID, &h.Name, &key, &h.Version, &made, &seen); err != nil {
		return Helper{}, err
	}
	h.Key, h.Made, h.Seen = key, moment(made), moment(seen)
	return h, nil
}

// Helpers returns all helpers in the order they were paired. People pair them by hand, so the list stays short.
func (db *DB) Helpers(ctx context.Context) ([]Helper, error) {
	helpers, err := db.helpers(ctx)
	if err != nil {
		return nil, fmt.Errorf("list helpers from %s: %w", db.path, err)
	}
	return helpers, nil
}

func (db *DB) helpers(ctx context.Context) ([]Helper, error) {
	rows, err := db.read.QueryContext(ctx, selectHelpers+" ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var helpers []Helper
	for rows.Next() {
		h, err := scanHelper(rows)
		if err != nil {
			return nil, err
		}
		helpers = append(helpers, h)
	}
	return helpers, rows.Err()
}

// HelperByID finds the helper that calls itself id, see HelperID. The list is short enough to look at each.
func (db *DB) HelperByID(ctx context.Context, id string) (Helper, error) {
	helpers, err := db.Helpers(ctx)
	if err != nil {
		return Helper{}, err
	}
	at := slices.IndexFunc(helpers, func(h Helper) bool { return HelperID(h.Key) == id })
	if at < 0 {
		return Helper{}, ErrNoHelper
	}
	return helpers[at], nil
}

// RemoveHelper forgets the helper with this name or number, and with it the code it used.
func (db *DB) RemoveHelper(ctx context.Context, nameOrID string) (Helper, error) {
	var h Helper
	err := db.inTx(ctx, "remove a helper", func(tx *sql.Tx) (err error) {
		// pair.Manager gives no name that looks like a number, so this is one helper at most.
		h, err = scanHelper(tx.QueryRowContext(ctx, "DELETE FROM helper WHERE name = ?1 OR CAST(id AS TEXT) = ?1 RETURNING "+helperColumns, nameOrID))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNoHelper
		}
		return err
	})
	if err != nil {
		return Helper{}, err
	}
	return h, nil
}
