package auth

import (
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
	swept     time.Time
	byAddress map[string]*record
	byName    map[string]*record
}

type record struct {
	fails []time.Time // the last few, oldest first
	level uint        // how many waits in a row
	until time.Time   // no try before this
}

// NewLimiter keeps at most most addresses and most names.
func NewLimiter(most int) *Limiter {
	return &Limiter{most: most, byAddress: map[string]*record{}, byName: map[string]*record{}}
}

// Wait returns how long address and name must wait before the next try; 0 means now.
func (l *Limiter) Wait(now time.Time, address netip.Addr, name string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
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
	l.fail(now, l.byAddress, addressKey(address))
	l.fail(now, l.byName, nameKey(name))
}

// Forget drops what is held against a name, after its right password. The address keeps its
// record: someone guessing from it could otherwise clear it with an account of their own.
func (l *Limiter) Forget(name string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.byName, nameKey(name))
}

func (l *Limiter) fail(now time.Time, in map[string]*record, key string) {
	r := in[key]
	if r == nil || r.over(now) {
		l.makeRoom(now, in)
		r = &record{}
		in[key] = r
	}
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
	return !r.until.After(now) && (len(r.fails) == 0 || now.Sub(r.fails[len(r.fails)-1]) > window)
}

// makeRoom keeps a map below its size. What is over goes first, looked for at most once a minute;
// after that anything goes, which only helps whoever floods us, and costs them the record they built.
func (l *Limiter) makeRoom(now time.Time, in map[string]*record) {
	if len(in) < l.most {
		return
	}
	if now.Sub(l.swept) >= time.Minute {
		l.swept = now
		for k, r := range in {
			if r.over(now) {
				delete(in, k)
			}
		}
	}
	for k := range in {
		if len(in) < l.most {
			break
		}
		delete(in, k)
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

func nameKey(name string) string { return strings.ToLower(strings.TrimSpace(name)) }
