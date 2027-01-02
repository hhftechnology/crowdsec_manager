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
	byDevice  map[string]*record
	swept     map[*map[string]*record]time.Time // when each map was last tidied
	// The addresses and names of the tries being checked. They are apart from the records, so a try
	// that counts nothing leaves nothing behind. There are as many as tries run at once.
	running map[string]bool
}

type record struct {
	fails []time.Time // the last few, oldest first
	level uint        // how many waits in a row
	until time.Time   // no try before this
}

// Outcomes of a try, for Begin.
const (
	tryFailed = iota
	tryOK
	tryUnknown // it could not be checked, so it counts neither way
)

// NewLimiter keeps at most most addresses and most names.
func NewLimiter(most int) *Limiter {
	return &Limiter{most: most, byAddress: map[string]*record{}, byName: map[string]*record{}, byDevice: map[string]*record{}, swept: map[*map[string]*record]time.Time{}, running: map[string]bool{}}
}

// Begin starts a try. Only one try at a time runs per address and per name, so guesses sent at once
// can't all pass before the first failure is counted: the others wait a second. When wait is 0, the
// caller must call done once with the outcome.
//
// device names a browser that signed in as this name before, or is empty. Such a browser is held only
// by its own record, as OWASP advises, so nobody can keep a person out by guessing at their name.
func (l *Limiter) Begin(now time.Time, address netip.Addr, name, device string) (done func(outcome int), wait time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	slots := []slot{{&l.byAddress, "a", addressKey(address)}, {&l.byName, "n", nameKey(name)}}
	if device != "" {
		slots = []slot{{&l.byDevice, "d", device}}
	}
	for _, s := range slots {
		if r := (*s.in)[s.key]; r != nil && r.until.After(now) {
			wait = max(wait, r.until.Sub(now))
		}
	}
	if wait > 0 {
		return nil, wait
	}
	for _, s := range slots {
		if l.running[s.kind+s.key] {
			return nil, time.Second
		}
	}
	for _, s := range slots {
		l.running[s.kind+s.key] = true
	}
	return func(outcome int) {
		l.mu.Lock()
		defer l.mu.Unlock()
		for _, s := range slots {
			delete(l.running, s.kind+s.key)
			switch {
			case outcome == tryFailed:
				l.fail(now, s.in, s.key)
			case outcome == tryOK && s.kind != "a":
				delete(*s.in, s.key)
			}
		}
	}, 0
}

// slot is one record that a try counts against.
type slot struct {
	in        *map[string]*record
	kind, key string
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

// waitAddress is Wait for the address alone.
func (l *Limiter) waitAddress(now time.Time, address netip.Addr) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	if r := l.byAddress[addressKey(address)]; r != nil && r.until.After(now) {
		return r.until.Sub(now)
	}
	return 0
}

// failAddress notes a failed try against the address alone.
func (l *Limiter) failAddress(now time.Time, address netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.fail(now, &l.byAddress, addressKey(address))
}

// failBoth notes a failed try without Begin, for the tests.
func (l *Limiter) failBoth(now time.Time, address netip.Addr, name string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.fail(now, &l.byAddress, addressKey(address))
	l.fail(now, &l.byName, nameKey(name))
}

// forget drops what is held against a name, after its right password. The address keeps its
// record: someone guessing from it could otherwise clear it with an account of their own.
func (l *Limiter) forget(name string) {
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

// over tells whether nothing is held any more: a whole window passed since the last failure and
// since the end of the last wait. Counted from the failure alone, the longest wait would end as the
// record is forgotten, and five quick guesses would be free again.
func (r *record) over(now time.Time) bool {
	last := r.until
	if len(r.fails) > 0 && r.fails[len(r.fails)-1].After(last) {
		last = r.fails[len(r.fails)-1]
	}
	return !r.until.After(now) && now.Sub(last) > window
}

// makeRoom keeps a map below its size. What is over goes first, looked for at most once a minute per
// map. Then the weakest record goes: one that makes nobody wait before one that does, the fewest
// failures first, then the wait that ends first. Only failures that each cost a hash, or as many
// addresses, can fill a map with strong records.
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
	for len(m) >= l.most {
		delete(m, weakest(now, m))
	}
}

// weakest looks at up to 64 records, from where Go's walk through the map happens to start, so a full
// map costs the same small work for each new record. A strong record goes only when all those it is
// compared with are as strong, which a flood of weak ones never makes.
func weakest(now time.Time, m map[string]*record) string {
	var key string
	var first *record
	looked := 0
	for k, r := range m {
		if first == nil || weaker(now, r, first) {
			key, first = k, r
		}
		if looked++; looked == 64 {
			break
		}
	}
	return key
}

func weaker(now time.Time, a, b *record) bool {
	if wa, wb := a.until.After(now), b.until.After(now); wa != wb {
		return wb
	}
	if len(a.fails) != len(b.fails) {
		return len(a.fails) < len(b.fails)
	}
	return a.until.Before(b.until)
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
