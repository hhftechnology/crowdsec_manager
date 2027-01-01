package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

const (
	// rowsPerTransaction keeps each write of a full answer short, so other sites get their turn.
	rowsPerTransaction = 1000
	// maxChanges and maxChangeText limit what a change list keeps in memory.
	maxChanges    = 20_000
	maxChangeText = 8 << 20
	// maxWords limits the texts whose numbers one transaction remembers.
	maxWords = 1000
)

var (
	// ErrTooManyChanges means a change list is longer than we keep in memory. Ask for a full answer instead.
	ErrTooManyChanges = errors.New("too many changes for one list; ask for everything instead")

	errReplaced = errors.New("a newer ban writer was opened for this site")
	errFinished = errors.New("this ban writer is finished")
)

// writerState is what we know about the bans of one site.
type writerState struct {
	turn  int64 // number of the writer that may write
	sync  int64 // the highest sync number among the site's bans
	known bool  // false: ask the database, which has to read all bans of the site
}

// change is a ban to store, or only the number of one to delete.
type change struct {
	row
	remove bool
}

// BanWriter writes one answer of CrowdSec. It is not safe for concurrent use.
//
// It keeps changes in memory and writes them in short transactions. Between calls it holds no
// transaction, connection or goroutine, so a slow answer blocks nobody and a forgotten writer costs
// only its memory.
type BanWriter struct {
	db      *DB
	site    int64
	full    bool
	turn    int64
	sync    int64
	changes []change
	text    int // bytes of text in changes
	err     error
}

// WriteBans starts writing an answer for a site. Changes are made in the order they are given.
//
// full means the answer holds every ban of the site. It is stored 1,000 changes at a time, and
// Commit removes the bans that it did not contain. A full answer without bans removes them all, so
// call Commit only when the answer was read to its end. If it stops halfway, the old bans and the new
// ones so far both stay, until the next full answer.
//
// Otherwise the answer is a list of changes: nothing is visible before Commit, and then all of it.
// The list stays in memory, so after 20,000 changes or 8 MB of text it fails with ErrTooManyChanges.
// 20,000 usual changes take 4 MB.
//
// One writer per site can write: a new one replaces the one before, whose next write fails. So a
// forgotten writer is never in the way, and two answers never mix. Bans of a full answer get a
// number one higher than the site's highest, and changes get the highest. A change list after a
// full answer that stopped is therefore safe: the next full answer has a higher number than both.
func (db *DB) WriteBans(ctx context.Context, site int64, full bool) (*BanWriter, error) {
	w := &BanWriter{db: db, site: site, full: full}
	// In a transaction, so that no write of an older writer is halfway.
	err := db.inTx(ctx, fmt.Sprintf("start writing bans of site %d", site), func(tx *sql.Tx) error {
		if err := checkSite(ctx, tx, site); err != nil {
			return err
		}
		state := db.state(site)
		if !state.known {
			if err := tx.QueryRowContext(ctx, "SELECT coalesce(max(sync), 0) FROM decision WHERE site = ?", site).Scan(&state.sync); err != nil {
				return err
			}
			state.known = true
		}
		state.turn++
		db.setState(site, state)
		w.turn, w.sync = state.turn, state.sync
		if full {
			w.sync++
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return w, nil
}

func (db *DB) state(site int64) writerState {
	db.mu.Lock()
	defer db.mu.Unlock()
	return db.writers[site]
}

func (db *DB) setState(site int64, s writerState) {
	db.mu.Lock()
	defer db.mu.Unlock()
	db.writers[site] = s
}

// Put adds a ban or replaces the one with the same number. ErrBadBan means only this ban was left
// out: the caller must log it, because nobody else will notice, and can go on. Every other error
// ends the writer, and then Commit fails too.
func (w *BanWriter) Put(ctx context.Context, b Ban) error {
	if w.err != nil {
		return w.err
	}
	r, err := b.check()
	if err != nil {
		return err
	}
	return w.add(ctx, change{row: r})
}

// Delete removes a ban. It is no error when there is none: CrowdSec can report a removal twice.
func (w *BanWriter) Delete(ctx context.Context, id int64) error {
	if w.err != nil {
		return w.err
	}
	return w.add(ctx, change{row: row{id: id}, remove: true})
}

// Commit writes what is left. When it fails, a change list changed nothing, and a full answer removed nothing.
func (w *BanWriter) Commit(ctx context.Context) error {
	if w.err != nil {
		return w.err
	}
	if w.full || len(w.changes) > 0 {
		if err := w.write(ctx, w.full); err != nil {
			return err
		}
	}
	return w.Rollback()
}

// Rollback drops what was not written yet. After Commit it does nothing, so it can be deferred.
func (w *BanWriter) Rollback() error {
	w.changes = nil
	if w.err == nil {
		w.err = errFinished
	}
	return nil
}

func (w *BanWriter) fail(err error) error {
	w.changes, w.err = nil, err
	return err
}

func (w *BanWriter) add(ctx context.Context, c change) error {
	w.text += len(c.value) + len(c.action) + len(c.reason) + len(c.origin)
	if !w.full && (len(w.changes) == maxChanges || w.text > maxChangeText) {
		return w.fail(fmt.Errorf("changes of site %d: %w", w.site, ErrTooManyChanges))
	}
	w.changes = append(w.changes, c)
	if w.full && len(w.changes) == rowsPerTransaction {
		return w.write(ctx, false)
	}
	return nil
}

// write stores the collected changes in one transaction. last also removes what a full answer did not contain.
func (w *BanWriter) write(ctx context.Context, last bool) error {
	err := w.db.inTx(ctx, fmt.Sprintf("write bans of site %d", w.site), func(tx *sql.Tx) error {
		state := w.db.state(w.site)
		if state.turn != w.turn {
			return errReplaced
		}
		if err := checkSite(ctx, tx, w.site); err != nil {
			return err // deleted while the answer came in
		}
		// If the commit fails we cannot be sure what is stored, so the next writer has to look.
		state.known = false
		w.db.setState(w.site, state)
		if err := w.apply(ctx, tx); err != nil {
			return err
		}
		if !last {
			return nil
		}
		_, err := tx.ExecContext(ctx, "DELETE FROM decision WHERE site = ? AND sync < ?", w.site, w.sync)
		return err
	})
	if err != nil {
		return w.fail(err)
	}
	w.db.wrote(w.site, w.turn, w.sync)
	clear(w.changes) // lets go of the texts
	w.changes = w.changes[:0]
	return nil
}

// wrote remembers the highest sync number, unless a newer writer has looked it up since.
func (db *DB) wrote(site, turn, sync int64) {
	db.mu.Lock()
	defer db.mu.Unlock()
	if s := db.writers[site]; s.turn == turn {
		db.writers[site] = writerState{turn: turn, sync: sync, known: true}
	}
}

const putBan = `INSERT INTO decision (site, id, scope, first, last, value, action, reason, origin, ends, sync)
	VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT (site, id) DO UPDATE SET scope = excluded.scope, first = excluded.first, last = excluded.last,
	value = excluded.value, action = excluded.action, reason = excluded.reason, origin = excluded.origin,
	ends = excluded.ends, sync = excluded.sync`

func (w *BanWriter) apply(ctx context.Context, tx *sql.Tx) error {
	put, err := tx.PrepareContext(ctx, putBan)
	if err != nil {
		return err
	}
	defer func() { _ = put.Close() }()
	remove, err := tx.PrepareContext(ctx, "DELETE FROM decision WHERE site = ? AND id = ?")
	if err != nil {
		return err
	}
	defer func() { _ = remove.Close() }()
	// For a context that can end, the driver starts a goroutine per statement. These statements
	// take microseconds, so looking at ctx between bans stops just as soon.
	quick := context.WithoutCancel(ctx)
	known := words{} // new for each transaction: a rollback takes back the numbers too
	for _, c := range w.changes {
		if err := ctx.Err(); err != nil {
			return err
		}
		if c.remove {
			_, err = remove.ExecContext(quick, w.site, c.id)
		} else {
			err = w.put(quick, tx, put, known, c.row)
		}
		if err != nil {
			return fmt.Errorf("ban %d: %w", c.id, err)
		}
	}
	return nil
}

func (w *BanWriter) put(ctx context.Context, tx *sql.Tx, put *sql.Stmt, known words, r row) error {
	var texts [3]int64
	for i, text := range []string{r.action, r.reason, r.origin} {
		id, err := known.number(ctx, tx, text)
		if err != nil {
			return err
		}
		texts[i] = id
	}
	// An address that is not there gives nil, which is stored as NULL.
	_, err := put.ExecContext(ctx, w.site, r.id, r.scope, r.first.AsSlice(), r.last.AsSlice(),
		sql.NullString{String: r.value, Valid: r.value != ""}, texts[0], texts[1], texts[2], r.ends, w.sync)
	return err
}

// words remembers the numbers of texts for one transaction.
type words map[string]int64

func (known words) number(ctx context.Context, tx *sql.Tx, text string) (int64, error) {
	if id, ok := known[text]; ok {
		return id, nil
	}
	var id int64
	err := tx.QueryRowContext(ctx, "SELECT id FROM word WHERE text = ?", text).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		err = tx.QueryRowContext(ctx, "INSERT INTO word (text) VALUES (?) RETURNING id", text).Scan(&id)
	}
	if err != nil {
		return 0, fmt.Errorf("store a text: %w", err)
	}
	if len(known) >= maxWords {
		clear(known)
	}
	known[text] = id
	return id, nil
}
