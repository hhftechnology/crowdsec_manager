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
// For each ban it looks in the index for an older one of the same address. DISTINCT would need a
// temporary file for many bans, and a container may have no place for one. Countries and AS are few
// and not in that index.
func (db *DB) TargetsInForce(ctx context.Context, site int64, now time.Time) (int, error) {
	return db.count(ctx, `SELECT
		(SELECT count(*) FROM decision AS d WHERE site = ?1 AND ends > ?2 AND first IS NOT NULL AND NOT EXISTS (
			SELECT 1 FROM decision AS older WHERE older.first = d.first AND older.last = d.last AND older.site = ?1
			AND older.id < d.id AND older.ends > ?2 AND older.action = d.action)) +
		(SELECT count(*) FROM (SELECT DISTINCT scope, value, action FROM decision WHERE site = ?1 AND ends > ?2 AND first IS NULL))`, site, now)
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
