package banwatch

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/crowdsec"
	"github.com/hhftechnology/crowdsec-manager/internal/store"
)

const (
	// silence is how long nothing may arrive, and longestAnswer how long an answer may take in all.
	// One limit for both would be too long for a site that hangs or too short for a million bans.
	silence       = time.Minute
	longestAnswer = 10 * time.Minute

	// shortAnswers is how often a full answer has to be too short before we believe it.
	shortAnswers = 3
)

// sink stores one answer. CrowdSec's package calls it for each ban as it arrives.
type sink struct {
	*follower
	needAll bool // refuse an answer that holds only changes
	quiet   *time.Timer

	bans           *store.BanWriter
	full, done     bool
	arrived        int // bans in the answer, also those left out
	added, removed int
	leftOutBans    int
	firstLeftOut   error
	broken         error // what went wrong here, and not at CrowdSec
}

// receive gets one answer within both limits. Only a complete answer gives no error.
func (s *sink) receive(ctx context.Context, from func(context.Context, crowdsec.Sink) error) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	whole := time.AfterFunc(longestAnswer, func() { cancel(errTooLong) })
	defer whole.Stop()
	s.quiet = time.AfterFunc(silence, func() { cancel(errSilent) })
	defer func() { s.quiet.Stop() }()

	err := from(ctx, s)
	if s.bans != nil {
		_ = s.bans.Rollback() // never fails; after Commit it does nothing
	}
	s.reportLeftOut()
	switch cause := context.Cause(ctx); {
	case err == nil && s.done:
		return nil
	case errors.Is(cause, errTooLong), errors.Is(cause, errSilent):
		return cause
	case s.broken != nil:
		return s.broken
	case err == nil:
		return errUnfinished
	}
	return err
}

// busy stops the clock for silence while we work: a slow disk of ours is not a silent CrowdSec.
// The returned function starts it anew, because something has just arrived.
func (s *sink) busy() func() {
	s.quiet.Stop()
	return func() { s.quiet.Reset(silence) }
}

func (s *sink) keep(err error) error {
	if err != nil {
		s.broken = err
	}
	return err
}

// Begin implements crowdsec.Sink.
func (s *sink) Begin(ctx context.Context, full bool) error {
	defer s.busy()()
	if s.needAll && !full {
		return s.keep(errNotEverything)
	}
	s.full = full
	bans, err := s.Store.WriteBans(ctx, s.Site.ID, full)
	if err != nil {
		return s.keep(&storeError{err})
	}
	s.bans = bans
	return nil
}

// Upsert implements crowdsec.Sink. The ban ends after the time it has left, counted from now on our
// own clock, so a wrong clock at CrowdSec does not matter. CrowdSec works that time out while it
// writes the answer, so now is right also for the last ban of a long list.
func (s *sink) Upsert(ctx context.Context, d crowdsec.Decision) error {
	defer s.busy()()
	s.arrived++
	if d.Simulate {
		return nil // CrowdSec only says what it would have done
	}
	err := s.bans.Put(ctx, toBan(d, time.Now()))
	if errors.Is(err, store.ErrBadBan) {
		s.leaveOut(err)
		return nil
	}
	if err != nil {
		return s.keep(&storeError{err})
	}
	s.added++
	return nil
}

// Skip implements crowdsec.Sink.
func (s *sink) Skip(_ context.Context, problem *crowdsec.DecisionError) {
	defer s.busy()()
	s.arrived++
	s.leaveOut(problem)
}

// Delete implements crowdsec.Sink.
func (s *sink) Delete(ctx context.Context, id int64) error {
	defer s.busy()()
	if err := s.bans.Delete(ctx, id); err != nil {
		return s.keep(&storeError{err})
	}
	s.removed++
	return nil
}

// Commit implements crowdsec.Sink.
func (s *sink) Commit(ctx context.Context) error {
	defer s.busy()()
	if s.full {
		if err := s.believe(s.arrived); err != nil {
			return s.keep(err)
		}
	}
	if err := s.bans.Commit(ctx); err != nil {
		return s.keep(&storeError{err})
	}
	s.done = true
	return nil
}

// believe refuses a full answer that is empty or less than half as long as the last one, until it
// came three times in a row. When CrowdSec can't read its own database, it ends its list early,
// but properly and with status 200. Taking that for the truth would remove bans that are in force.
func (f *follower) believe(bans int) error {
	if (bans > 0 || f.held == 0) && 2*bans >= f.held {
		f.short = 0
		return nil
	}
	if f.short++; f.short < shortAnswers {
		return errShort
	}
	f.short = 0
	return nil
}

func (s *sink) leaveOut(err error) {
	if s.leftOutBans++; s.firstLeftOut == nil {
		s.firstLeftOut = err
	}
}

// reportLeftOut writes one line for an answer, however many bans were left out, and none when it
// would say the same as the last one: lists of recent bans repeat them.
func (s *sink) reportLeftOut() {
	if s.leftOutBans == 0 {
		return
	}
	text := fmt.Sprint(s.leftOutBans, s.firstLeftOut)
	if text != s.leftOut {
		s.log.Warn("bans left out", "count", s.leftOutBans, "first", s.firstLeftOut)
	}
	s.leftOut = text
}

// toBan gives the ban as the database wants it. What can't be read stays empty, and the database
// then says which field is wrong.
func toBan(d crowdsec.Decision, now time.Time) store.Ban {
	b := store.Ban{
		ID: d.ID, Scope: d.Scope, Value: d.Value,
		Action: d.Action, Reason: d.Reason, Origin: d.Origin,
		Ends: now.Add(d.Left),
	}
	if d.Scope != "ip" && d.Scope != "range" {
		return b
	}
	if strings.Contains(d.Value, "/") { // also with the scope ip
		if p, err := netip.ParsePrefix(d.Value); err == nil {
			b.First, b.Last = ends(p)
		}
	} else if a, err := netip.ParseAddr(d.Value); err == nil {
		b.First, b.Last = a, a
	}
	return b
}

// ends returns the first and last address of a network.
func ends(p netip.Prefix) (first, last netip.Addr) {
	first = p.Masked().Addr()
	bytes := first.AsSlice()
	for i := range bytes {
		host := min(max(8*(i+1)-p.Bits(), 0), 8) // bits of this byte that are not part of the network
		bytes[i] |= byte(1<<host - 1)
	}
	last, _ = netip.AddrFromSlice(bytes) // the length is right
	return first, last
}
