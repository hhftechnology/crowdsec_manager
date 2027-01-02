package banwatch

import (
	"context"
	"time"
)

// lookPause is how long after a look whether our key is gone the next one is allowed.
const lookPause = time.Hour

// newKey reports whether the next Pull has a new key, because ours is gone at CrowdSec. It looks at
// most once an hour, so nothing that goes wrong with keys can go round in circles.
func (f *follower) newKey(ctx context.Context) bool {
	if f.KeyGone == nil || !f.looked.IsZero() && time.Since(f.looked) < lookPause {
		return false
	}
	f.looked = time.Now()
	gone, err := f.KeyGone(ctx)
	if err != nil && ctx.Err() == nil {
		f.log.Warn("could not find out why CrowdSec refuses the key", "error", err)
	}
	if gone {
		f.log.Info("CrowdSec no longer has our key, it was set up again; making a new one")
	}
	return gone
}
