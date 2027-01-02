package store

import (
	"context"
	"fmt"
	"time"
)

// BansInForce counts the bans of a site that have not ended at now, of every scope.
func (db *DB) BansInForce(ctx context.Context, site int64, now time.Time) (int, error) {
	return db.count(ctx, "SELECT count(*) FROM decision WHERE site = ? AND ends > ?", site, now)
}

// TargetsInForce is like BansInForce, but counts bans of the same address and action once.
//
// It looks for an older ban of the same target in the index, one ban after the other. DISTINCT would
// need a temporary file for many bans, and a container may have no place for one.
func (db *DB) TargetsInForce(ctx context.Context, site int64, now time.Time) (int, error) {
	return db.count(ctx, `SELECT count(*) FROM decision AS d WHERE site = ?1 AND ends > ?2 AND NOT EXISTS (
		SELECT 1 FROM decision AS older WHERE older.first IS d.first AND older.last IS d.last AND older.site = ?1
		AND older.id < d.id AND older.ends > ?2 AND older.action = d.action AND older.scope = d.scope AND older.value IS d.value)`, site, now)
}

func (db *DB) count(ctx context.Context, query string, site int64, now time.Time) (int, error) {
	var n int
	err := db.read.QueryRowContext(ctx, query, site, now.Unix()).Scan(&n)
	if err == nil && n == 0 {
		err = checkSite(ctx, db.read, site)
	}
	if err != nil {
		return 0, fmt.Errorf("count bans of site %d in %s: %w", site, db.path, err)
	}
	return n, nil
}
