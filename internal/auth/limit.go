package auth

import (
	"crypto/sha256"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// The slow-down for guessing. After 5 failures within 15 minutes from one address, or for one name,
// the next try waits a minute, and every failure after that doubles the wait, up to 15 minutes.
// When the wait is over and 15 minutes passed since the last failure, it is forgotten.
const (
	failures  = 5
	window    = 15 * time.Minute
	firstWait = time.Minute
	mostWait  = 15 * time.Minute
)

// Limiter holds the failures of recent sign-ins. It keeps at most a fixed number of addresses and of
// names, so a flood of made-up ones can't fill the memory. It is safe for concurrent use.
type Limiter struct {
	mu        sync.Mutex
	most      int
	byAddress map[string]*record
	byName    map[string]*record
	swept     map[*map[string]*record]time.Time // when each map was last tidied
}

type record struct {
	fails []time.Time // the last few, oldest first
	level uint        // how many waits in a row
	until time.Time   // no try before this
	busy  bool        // a try is being checked
}

// Outcomes of a try, for Begin.
const (
	tryFailed = iota
	tryOK
	tryUnknown // it could not be checked, so it counts neither way
)

// NewLimiter keeps at most most addresses and most names.
func NewLimiter(most int) *Limiter {
	return &Limiter{most: most, byAddress: map[string]*record{}, byName: map[string]*record{}, swept: map[*map[string]*record]time.Time{}}
}

// Begin starts a try. Only one try at a time runs per address and per name, so guesses sent at once
// can't all pass before the first failure is counted: the others wait a second. When wait is 0, the
// caller must call done once with the outcome.
func (l *Limiter) Begin(now time.Time, address netip.Addr, name string) (done func(outcome int), wait time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if wait := l.wait(now, address, name); wait > 0 {
		return nil, wait
	}
	a, n := addressKey(address), nameKey(name)
	ra, rn := l.take(now, &l.byAddress, a), l.take(now, &l.byName, n)
	if ra.busy || rn.busy {
		return nil, time.Second
	}
	ra.busy, rn.busy = true, true
	return func(outcome int) {
		l.mu.Lock()
		defer l.mu.Unlock()
		ra.busy, rn.busy = false, false
		switch outcome {
		case tryFailed:
			l.fail(now, &l.byAddress, a)
			l.fail(now, &l.byName, n)
		case tryOK:
			delete(l.byName, n)
		}
	}, 0
}

// Wait returns how long address and name must wait before the next try; 0 means now.
func (l *Limiter) Wait(now time.Time, address netip.Addr, name string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.wait(now, address, name)
}

func (l *Limiter) wait(now time.Time, address netip.Addr, name string) time.Duration {
	var wait time.Duration
	for _, r := range []*record{l.byAddress[addressKey(address)], l.byName[nameKey(name)]} {
		if r != nil && r.until.After(now) {
			wait = max(wait, r.until.Sub(now))
		}
	}
	return wait
}

// Fail notes a failed sign-in.
func (l *Limiter) Fail(now time.Time, address netip.Addr, name string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.fail(now, &l.byAddress, addressKey(address))
	l.fail(now, &l.byName, nameKey(name))
}

// Forget drops what is held against a name, after its right password. The address keeps its
// record: someone guessing from it could otherwise clear it with an account of their own.
func (l *Limiter) Forget(name string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.byName, nameKey(name))
}

// take returns the record of key, a new one when there is none or it is over.
func (l *Limiter) take(now time.Time, in *map[string]*record, key string) *record {
	r := (*in)[key]
	if r == nil || r.over(now) {
		l.makeRoom(now, in)
		r = &record{}
		(*in)[key] = r
	}
	return r
}

func (l *Limiter) fail(now time.Time, in *map[string]*record, key string) {
	r := l.take(now, in, key)
	for len(r.fails) > 0 && now.Sub(r.fails[0]) > window {
		r.fails = r.fails[1:]
	}
	if len(r.fails) == failures {
		r.fails = r.fails[1:]
	}
	r.fails = append(r.fails, now)
	// Once it had to wait, each failure before it is forgotten waits longer.
	if r.level > 0 || len(r.fails) == failures {
		r.until = now.Add(min(firstWait<<r.level, mostWait))
		r.level = min(r.level+1, 4) // 1 << 4 minutes is past the longest wait
	}
}

// over tells whether nothing is held any more.
func (r *record) over(now time.Time) bool {
	return !r.busy && !r.until.After(now) && (len(r.fails) == 0 || now.Sub(r.fails[len(r.fails)-1]) > window)
}

// makeRoom keeps a map below its size. What is over goes first, looked for at most once a minute per
// map; then records that don't make anyone wait; those that do only when nothing else is left.
func (l *Limiter) makeRoom(now time.Time, in *map[string]*record) {
	m := *in
	if len(m) < l.most {
		return
	}
	if now.Sub(l.swept[in]) >= time.Minute {
		l.swept[in] = now
		for k, r := range m {
			if r.over(now) {
				delete(m, k)
			}
		}
	}
	for _, spare := range []func(*record) bool{
		func(r *record) bool { return !r.busy && !r.until.After(now) },
		func(r *record) bool { return !r.busy },
		func(*record) bool { return true },
	} {
		for k, r := range m {
			if len(m) < l.most {
				return
			}
			if spare(r) {
				delete(m, k)
			}
		}
	}
}

// addressKey groups IPv6 by its /64: one home or one server gets a whole /64.
func addressKey(a netip.Addr) string {
	if a.Is6() {
		p, _ := a.Prefix(64)
		return p.String()
	}
	return a.String()
}

// nameKey is the SHA-256 of the name, so a long name costs no more memory than a short one.
func nameKey(name string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(name))))
	return string(sum[:])
}
