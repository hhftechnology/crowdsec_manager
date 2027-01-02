package banwatch

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/crowdsec"
	"github.com/hhftechnology/crowdsec-manager/internal/store"
)

const (
	// longestSilence is how long nothing may arrive, and longestAnswer how long an answer may take in all.
	// One limit for both would be too long for a site that hangs or too short for a million bans.
	longestSilence = time.Minute
	longestAnswer  = 10 * time.Minute

	// tailSize must not be less than the bans of a full answer that the database stores at a time.
	tailSize = 1000
	// tailPart is how many of them are written at a time: the database limits the text of changes.
	tailPart = 100
)

// sink stores one answer. CrowdSec's package calls it for each ban as it arrives.
type sink struct {
	*follower
	needAll bool // refuse an answer that holds only changes
	newest  bool // the list leaves out all but the newest ban of an address and action, as cscli does
	quiet   *silence

	bans           *store.BanWriter
	full, done     bool
	inForce        int         // bans we held when a full answer began, counted like the list does
	tail           []store.Ban // the last bans of a list that is still short; some may not be stored yet
	believed       bool        // the answer is short, but has been for long
	added, removed int
	ids            int64 // sum of the numbers of added bans, to notice other ones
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
	s.quiet = &silence{timer: time.AfterFunc(longestSilence, func() { cancel(errSilent) })}
	defer func() { _ = s.quiet.work() }() // stops its clock for good
	ctx = context.WithValue(ctx, silenceKey{}, s.quiet)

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

func (s *sink) keep(err error) error {
	if err != nil {
		s.broken = err
	}
	return err
}

// Begin implements crowdsec.Sink.
func (s *sink) Begin(ctx context.Context, full bool) error {
	defer s.quiet.work()()
	if s.needAll && !full {
		return s.keep(errNotEverything)
	}
	s.full = full
	if full {
		count := s.Store.BansInForce
		if s.newest {
			count = s.Store.TargetsInForce
		}
		var err error
		if s.inForce, err = count(ctx, s.Site.ID, time.Now()); err != nil {
			return s.keep(&storeError{err})
		}
	}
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
	defer s.quiet.work()()
	b := toBan(d, time.Now())
	err := s.bans.Put(ctx, b)
	if errors.Is(err, store.ErrBadBan) {
		s.leaveOut(err)
		return nil
	}
	if err != nil {
		return s.keep(&storeError{err})
	}
	s.added++
	s.ids += d.ID
	if s.full && 2*s.added < s.inForce {
		if len(s.tail) == 2*tailSize {
			s.tail = append(s.tail[:0], s.tail[tailSize:]...)
		}
		s.tail = append(s.tail, b)
	}
	return nil
}

// Skip implements crowdsec.Sink.
func (s *sink) Skip(_ context.Context, problem *crowdsec.DecisionError) {
	defer s.quiet.work()()
	s.leaveOut(problem)
}

// Delete implements crowdsec.Sink.
func (s *sink) Delete(ctx context.Context, id int64) error {
	defer s.quiet.work()()
	if err := s.bans.Delete(ctx, id); err != nil {
		return s.keep(&storeError{err})
	}
	s.removed++
	return nil
}

// Commit implements crowdsec.Sink.
func (s *sink) Commit(ctx context.Context) error {
	defer s.quiet.work()()
	if s.full {
		var err error
		if s.believed, err = s.doubt.believe(s.added, s.inForce, time.Now()); err != nil {
			if failed := s.storeTail(ctx); failed != nil {
				err = failed
			}
			return s.keep(err)
		}
	}
	if err := s.bans.Commit(ctx); err != nil {
		return s.keep(&storeError{err})
	}
	s.done = true
	s.reportBelieved()
	return nil
}

// storeTail stores what the database would drop with a full answer that is not committed. Only
// removals wait for a short list to be believed: its bans are in force.
func (s *sink) storeTail(ctx context.Context) error {
	_ = s.bans.Rollback()
	for some := range slices.Chunk(s.tail, tailPart) {
		if err := s.storeChanges(ctx, some); err != nil {
			return &storeError{err}
		}
	}
	if s.ids != s.doubt.told { // or the same bans would be news every minute
		s.doubt.told = s.ids
		s.tell(Change{State: s.state, Problem: s.problem, Added: s.added})
	}
	return nil
}

func (s *sink) storeChanges(ctx context.Context, bans []store.Ban) error {
	w, err := s.Store.WriteBans(ctx, s.Site.ID, false)
	if err != nil {
		return err
	}
	for _, b := range bans {
		if err := w.Put(ctx, b); err != nil {
			return err
		}
	}
	return w.Commit(ctx)
}

// reportBelieved notes when a short list removed many bans, and when a later one brought them back.
func (s *sink) reportBelieved() {
	switch {
	case s.believed:
		s.doubt.emptied = true
		s.log.Warn("a short list was believed after 10 minutes", "held", s.inForce, "left", s.added)
	case s.full && s.doubt.emptied && s.added > 2*s.inForce:
		s.doubt.emptied = false
		s.log.Info("a full list brought bans back", "count", s.added-s.inForce)
	}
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
