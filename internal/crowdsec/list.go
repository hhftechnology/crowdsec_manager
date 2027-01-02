package crowdsec

import (
	"context"
	"fmt"
	"io"
	"time"
)

// Decisions gives sink everything that is in force, for when the stream can't be reached.
//
// It has the same bans as the stream with one difference: of several with the same address and action,
// cscli prints only the newest. So a longer ban is missing behind a shorter one that came later. An address
// can even be missing when the newest was deleted but came in one import with others that are in force.
// The next full answer of the stream puts that right.
func (c *Cscli) Decisions(ctx context.Context, sink Sink) error {
	return c.listDecisions(ctx, sink, true)
}

// RecentDecisions gives sink what was added in the last part of time. Removals are not in it.
//
// CrowdSec compares with the start of the attack, not with the moment of the ban. A slow attack can have
// started long before, so since should be much longer than the time between two calls, and Decisions
// has to follow now and then.
func (c *Cscli) RecentDecisions(ctx context.Context, since time.Duration, sink Sink) error {
	if since <= 0 {
		return fmt.Errorf("list decisions of the last %v: must be more than 0", since)
	}
	return c.listDecisions(ctx, sink, false, "--since="+since.String())
}

// listDecisions commits only after cscli ended well: a list that stopped halfway looks complete.
// Without --all there are no bans from the community and from subscribed lists, and without --limit
// only those of 100 alerts.
func (c *Cscli) listDecisions(ctx context.Context, sink Sink, full bool, more ...string) error {
	in, err := begin(ctx, sink, full)
	if err != nil {
		return err
	}
	err = c.Run(ctx, nil, func(r io.Reader) error {
		for d, err := range DecodeDecisionsCSV(r) {
			if err := in.add(ctx, d, err); err != nil {
				return err
			}
		}
		return nil
	}, append([]string{"decisions", "list", "--all", "--limit=0", "-o", "raw"}, more...)...)
	if err != nil {
		return err
	}
	return in.commit(ctx)
}
