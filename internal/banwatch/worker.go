// Package banwatch keeps our copy of each site's bans up to date, with one worker per site.
package banwatch

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/crowdsec"
	"github.com/hhftechnology/crowdsec-manager/internal/store"
)

// State says how a worker gets its bans.
type State string

// The states of a worker.
const (
	StateFull      State = "full"      // asks the stream for everything, at the start and after any failure
	StateFollowing State = "following" // gets each change from the stream
	StateFallback  State = "fallback"  // the stream can't be reached: lists from cscli, and removals come late
	StateStopped   State = "stopped"   // CrowdSec refuses our key: nothing more happens until a restart
)

const (
	// Pauses between two answers, from the end of one to the start of the next.
	usualPause           = 30 * time.Second
	watchedPause         = 5 * time.Second
	fallbackPause        = 5 * time.Minute
	fallbackWatchedPause = 30 * time.Second

	streamPause     = 5 * time.Minute // in fallback, until the stream is tried again
	everythingPause = 2 * time.Hour   // in fallback, until a full list shows what was removed
	networkTries    = 3               // failures in a row before the fallback

	// overlap is how much further back than needed a list of recent bans goes. CrowdSec compares with
	// the time of the first bad request, and a slow attack can go on for minutes before it is banned.
	overlap = 15 * time.Minute

	firstWait   = time.Second // after a failure; then twice as long each time
	longestWait = time.Minute
	moreWait    = 0.2 // up to this part is added at random, so that many sites don't ask together

	// seenPause keeps an idle site that someone watches from causing a write every 5 s.
	seenPause = time.Minute
)

// Worker follows one site. Set the fields before Run and leave them alone afterwards.
type Worker struct {
	Site store.Site
	// Pull asks the stream for changes, or for everything after it failed. It is Stream.Pull.
	Pull func(ctx context.Context, s crowdsec.Sink) error
	// Reset makes the next Pull ask for everything. The worker wants that now and then, to find what was missed.
	Reset func()
	// Full and Recent get all bans, or those since some time, without the stream.
	Full   func(ctx context.Context, s crowdsec.Sink) error
	Recent func(ctx context.Context, since time.Duration, s crowdsec.Sink) error
	Store  *store.DB
	// KeyGone, if not nil, is asked when CrowdSec refuses the key. True means that CrowdSec no longer
	// has it, and that the next Pull makes a new one. With nil the worker just stops.
	KeyGone func(ctx context.Context) (bool, error)
	// Notify, if not nil, is told each change of state, problem or bans. The worker calls it itself,
	// one call at a time, and waits for it. So it must not block: hand the change on and return.
	Notify func(Change)
	Log    *slog.Logger

	random func() float64 // from 0 to 1, for tests

	mu       sync.Mutex
	watchers int
	wake     chan struct{}
}

// Change is what happened at a site. Neither it nor the log ever holds the key.
type Change struct {
	Site  string // its slug
	State State
	// Everything means that Added counts all bans the site has now, not only new ones, and that
	// Removed is unknown and 0.
	Everything bool
	// Added counts new and changed bans. Removed counts what CrowdSec reported as removed, which can
	// be the same ban twice.
	Added, Removed int
	// Problem says in plain words what is wrong and what to do. Empty means all is well.
	Problem string
}

// Watch says that someone is looking at the site, so changes are asked for more often until done is
// called. A worker that sleeps notices at once. It does not shorten the wait after a failure, and a
// stopped worker stays stopped. Calling done again does nothing.
func (w *Worker) Watch() (done func()) {
	w.mu.Lock()
	w.watchers++
	w.mu.Unlock()
	select {
	case w.woken() <- struct{}{}:
	default: // it was woken already and has not looked yet
	}
	return sync.OnceFunc(func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.watchers--
	})
}

func (w *Worker) woken() chan struct{} {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.wake == nil {
		w.wake = make(chan struct{}, 1)
	}
	return w.wake
}

// pause picks the pause for now.
func (w *Worker) pause(usual, watched time.Duration) time.Duration {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.watchers > 0 {
		return watched
	}
	return usual
}

// Run follows the site until ctx ends. Call it once. It starts no goroutine that outlives it.
func (w *Worker) Run(ctx context.Context) {
	f := &follower{Worker: w, log: w.Log.With("site", w.Site.Slug), needAll: true}
	f.tell(Change{State: StateFull})
	for ctx.Err() == nil && f.state != StateStopped {
		if f.state == StateFallback {
			f.fallBack(ctx)
		} else {
			f.follow(ctx)
		}
	}
	<-ctx.Done()
}

// follower is what a worker knows while it runs. Only Run's goroutine uses it.
type follower struct {
	*Worker
	log     *slog.Logger
	state   State
	problem string

	needAll  bool      // the next answer of the stream has to hold everything
	tries    int       // failures in a row of what is asked now, stream or list, for the wait
	lost     int       // network failures in a row
	good     time.Time // start of the last good answer: nothing added before it is missing
	complete time.Time // start of the last answer after which removals were known too
	seen     time.Time // when the last contact was noted
	leftOut  string    // what was last logged about bans left out

	doubt  doubt
	checks checks
	looked time.Time // for the key, after it was refused
	stream string    // in fallback, what is wrong with the stream
}

// follow gets one answer from the stream and then waits.
func (f *follower) follow(ctx context.Context) {
	if !f.needAll && !time.Now().Before(f.checks.next) {
		f.Reset()
		f.needAll = true
	}
	if err := f.askStream(ctx); err == nil {
		f.sleep(ctx, f.pauseFrom(time.Now(), usualPause, watchedPause))
	} else if f.state == StateFull {
		f.sleep(ctx, f.waitAfter(err))
	}
}

// fallBack reads lists until the stream answers again or refuses us.
func (f *follower) fallBack(ctx context.Context) {
	f.tries = 0
	streamAt := time.Now().Add(streamPause)
	listAt := f.pauseFrom(time.Time{}, 0, 0) // at once
	for f.state == StateFallback && ctx.Err() == nil {
		switch now := time.Now(); {
		case !now.Before(streamAt):
			_ = f.askStream(ctx) // the state says whether it went well
			streamAt = time.Now().Add(streamPause)
		case !now.Before(listAt()):
			failed := f.tries > 0
			if err := f.askCscli(ctx); err != nil {
				listAt = f.waitAfter(err)
				if hung(err) {
					// The command goes on in the container, where nothing of ours can end it.
					listAt = f.pauseFrom(time.Now(), fallbackPause, fallbackPause)
				}
				break
			}
			listAt = f.pauseFrom(time.Now(), fallbackPause, fallbackWatchedPause)
			if failed {
				streamAt = time.Now() // CrowdSec is back after a restart, so the stream likely is too
			}
		default:
			f.sleep(ctx, func() time.Time { return earlier(streamAt, listAt()) })
		}
	}
}

func earlier(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// pauseFrom gives the time of the next answer. It changes when someone starts or stops watching.
func (f *follower) pauseFrom(end time.Time, usual, watched time.Duration) func() time.Time {
	return func() time.Time { return end.Add(f.pause(usual, watched)) }
}

// waitAfter gives the time of the next try after a failure.
func (f *follower) waitAfter(err error) func() time.Time {
	f.tries++
	random := f.random
	if random == nil {
		random = rand.Float64
	}
	wait := min(firstWait<<min(f.tries-1, 10), longestWait)
	if errors.Is(err, errShort) {
		wait = doubtPause
	}
	at := time.Now().Add(wait + time.Duration(float64(wait)*moreWait*random()))
	return func() time.Time { return at }
}

// sleep waits until due, which is asked again each time someone starts to watch.
func (f *follower) sleep(ctx context.Context, due func() time.Time) {
	for {
		wait := time.Until(due())
		if wait <= 0 {
			return
		}
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-f.woken():
		case <-ctx.Done():
			timer.Stop()
			return
		}
		timer.Stop()
	}
}

// askStream asks the stream once.
func (f *follower) askStream(ctx context.Context) error {
	s := &sink{follower: f, needAll: f.needAll}
	start := time.Now()
	if err := s.receive(ctx, f.Pull); err != nil {
		f.needAll = true
		if refused(err) && f.newKey(ctx) {
			return f.askStream(ctx) // newKey allows that once an hour
		}
		f.failed(ctx, err)
		return err
	}
	f.needAll, f.lost = false, 0
	f.complete = start
	if s.full {
		f.checks.had(time.Now(), s.believed)
	}
	f.succeeded(ctx, start, StateFollowing, s)
	return nil
}

// askCscli asks cscli once, for everything when removals are due.
func (f *follower) askCscli(ctx context.Context) error {
	start := time.Now()
	everything := f.complete.IsZero() || start.Sub(f.complete) >= everythingPause
	s := &sink{follower: f, needAll: everything, newest: true}
	from := f.Full
	if !everything {
		from = func(ctx context.Context, s crowdsec.Sink) error {
			return f.Recent(ctx, start.Sub(f.good)+overlap, s)
		}
	}
	if err := s.receive(ctx, from); err != nil {
		if tooManyChanges(err) {
			f.complete = time.Time{} // so the next list is a full one
		}
		f.listFailed(ctx, err)
		return err
	}
	if everything {
		f.complete = start
	}
	if s.believed {
		f.checks.had(time.Now(), true)
	}
	f.succeeded(ctx, start, StateFallback, s)
	return nil
}

func (f *follower) succeeded(ctx context.Context, start time.Time, state State, s *sink) {
	f.tries, f.good = 0, start
	problem := ""
	if state == StateFallback {
		problem = inFallback(f.stream)
	}
	f.tell(Change{State: state, Everything: s.full, Added: s.added, Removed: s.removed, Problem: problem})
	f.note(ctx)
}

// note writes down the contact with the site, at most once a minute.
func (f *follower) note(ctx context.Context) {
	now := time.Now()
	if !f.seen.IsZero() && now.Sub(f.seen) < seenPause {
		return
	}
	f.seen = now // also when it fails, or a full disk would fill the log
	if err := f.Store.SawSite(ctx, f.Site.ID, now); err != nil && ctx.Err() == nil {
		f.log.Warn("could not note the contact", "error", err)
	}
}

// failed decides what comes after an error of the stream.
func (f *follower) failed(ctx context.Context, err error) {
	if ctx.Err() != nil {
		return // we were told to stop, which is no failure
	}
	trouble := explain(err)
	switch {
	case refused(err):
		f.tell(Change{State: StateStopped, Problem: trouble})
		return
	case f.state == StateFallback:
		// Only news if the lists are fine. Otherwise people were told what is wrong with those.
		if before := inFallback(f.stream); f.problem == before {
			f.tell(Change{State: StateFallback, Problem: inFallback(trouble)})
		}
		f.stream = trouble
		return
	case !errors.Is(err, errShort):
		f.doubt.clear()
	}
	if !network(err) {
		f.lost = 0
	} else if f.lost++; f.lost >= networkTries {
		f.stream = trouble
		f.tell(Change{State: StateFallback, Problem: inFallback(trouble)})
		return
	}
	f.tell(Change{State: StateFull, Problem: trouble})
}

// listFailed tells what is wrong with cscli. The state stays, because there is no other way left.
func (f *follower) listFailed(ctx context.Context, err error) {
	if ctx.Err() != nil {
		return
	}
	if !errors.Is(err, errShort) {
		f.doubt.clear()
	}
	f.tell(Change{State: StateFallback, Problem: explain(err)})
}

// tell passes a change on when there is one. Only a new state or problem is worth a line in the log.
func (f *follower) tell(c Change) {
	news := c.State != f.state || c.Problem != f.problem
	if !news && c.Added == 0 && c.Removed == 0 {
		return
	}
	f.state, f.problem = c.State, c.Problem
	switch {
	case !news:
	case c.State == StateStopped:
		f.log.Error("site is no longer followed", "problem", c.Problem)
	case c.Problem != "":
		f.log.Warn("trouble with a site", "state", string(c.State), "problem", c.Problem)
	case c.State == StateFollowing:
		f.log.Info("site is followed", "bans", c.Added)
	}
	if f.Notify != nil {
		c.Site = f.Site.Slug
		f.Notify(c)
	}
}
