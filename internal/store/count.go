package store

import (
	"context"
	"fmt"
	"time"
)

// BansInForce counts the bans of a site that have not ended at now, of every scope.
func (db *DB) BansInForce(ctx context.Context, site int64, now time.Time) (int, error) {
	var n int
	err := db.read.QueryRowContext(ctx, "SELECT count(*) FROM decision WHERE site = ? AND ends > ?", site, now.Unix()).Scan(&n)
	if err == nil && n == 0 {
		err = checkSite(ctx, db.read, site)
	}
	if err != nil {
		return 0, fmt.Errorf("count bans of site %d in %s: %w", site, db.path, err)
	}
	return n, nil
}
