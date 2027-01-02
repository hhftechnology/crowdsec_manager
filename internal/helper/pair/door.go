package pair

import (
	"net/netip"
	"sync"
	"time"
)

const (
	maxPairings   = 16 // at once; each can cost a few hundred kilobytes before it has proven anything
	maxPerAddress = 4
	maxWrong      = 5 // then the address pauses
	pauseTime     = time.Minute
	maxAddresses  = 1000 // with wrong codes that are remembered
)

// door decides who may try to pair. All of it is in memory: a restart forgives.
// Addresses are blocks, see block.
type door struct {
	mu      sync.Mutex
	total   int
	running map[netip.Prefix]int
	guesses map[netip.Prefix]guesses
}

type guesses struct {
	wrong int
	last  time.Time
	until time.Time // end of the pause; zero without one
}

func newDoor() *door {
	return &door{running: map[netip.Prefix]int{}, guesses: map[netip.Prefix]guesses{}}
}

// block is what counts as one address. In IPv6 one customer has at least a /64, so that is one.
func block(a netip.Addr) netip.Prefix {
	a = a.Unmap().WithZone("")
	bits := a.BitLen()
	if a.Is6() {
		bits = 64
	}
	p, _ := a.Prefix(bits) // fails only for no address at all; all of those share the empty one
	return p
}

// enter lets a caller in, until leave is called.
func (d *door) enter(from netip.Prefix, now time.Time) (leave func(), err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if now.Before(d.guesses[from].until) {
		return nil, ErrPaused
	}
	if d.total >= maxPairings || d.running[from] >= maxPerAddress {
		return nil, ErrBusy
	}
	d.total++
	d.running[from]++
	return func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.total--
		if d.running[from]--; d.running[from] == 0 {
			delete(d.running, from)
		}
	}, nil
}

func (d *door) paused(from netip.Prefix, now time.Time) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return now.Before(d.guesses[from].until)
}

// wrong counts a wrong code.
func (d *door) wrong(from netip.Prefix, now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	g, known := d.guesses[from]
	if !known && len(d.guesses) >= maxAddresses {
		d.forgetOldest()
	}
	g.last = now
	if g.wrong++; g.wrong >= maxWrong {
		g.wrong, g.until = 0, now.Add(pauseTime)
	}
	d.guesses[from] = g
}

func (d *door) forgetOldest() {
	var oldest netip.Prefix
	var last time.Time
	for from, g := range d.guesses {
		if last.IsZero() || g.last.Before(last) {
			oldest, last = from, g.last
		}
	}
	delete(d.guesses, oldest)
}
