package pair

import (
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"
)

const (
	maxPairings   = 16 // at once; each can cost a few hundred kilobytes before it has proven anything
	maxPerAddress = 4
	maxWrong      = 5 // then the address pauses
	pauseTime     = time.Minute
	forgetTime    = 15 * time.Minute // without a wrong code, all earlier ones are forgotten
	maxAddresses  = 1000             // with wrong codes that are remembered
)

// door limits how many pair at the same time, and counts wrong codes. All of it is in memory: a restart forgives.
// Addresses are blocks, see block.
type door struct {
	mu      sync.Mutex
	places  []*place // the oldest first
	guesses map[netip.Prefix]guesses
}

// place belongs to one pairing that runs.
type place struct {
	from    netip.Prefix
	drop    func() // ends the pairing
	asked   bool   // its whole question is here, so it is as good as done
	dropped bool
}

type guesses struct {
	wrong int
	last  time.Time
	until time.Time // end of the pause; zero without one
}

// verdict is what a wrong code leads to.
type verdict int

const (
	counted verdict = iota
	pauseBegins
	paused
)

func newDoor() *door { return &door{guesses: map[netip.Prefix]guesses{}} }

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

// enter gives a caller a place, until leave is called. If all are taken, the oldest caller that has not asked yet
// must go: otherwise a few that say nothing would keep everybody out. drop ends the pairing in that case.
func (d *door) enter(from netip.Prefix, drop func()) (*place, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	same := 0
	for _, p := range d.places {
		if p.from == from {
			same++
		}
	}
	if same >= maxPerAddress && !d.dropOldest(func(p *place) bool { return p.from == from }) ||
		len(d.places) >= maxPairings && !d.dropOldest(func(*place) bool { return true }) {
		return nil, ErrBusy
	}
	p := &place{from: from, drop: drop}
	d.places = append(d.places, p)
	return p, nil
}

func (d *door) dropOldest(which func(*place) bool) bool {
	i := slices.IndexFunc(d.places, func(p *place) bool { return !p.asked && which(p) })
	if i < 0 {
		return false
	}
	d.places[i].dropped = true
	d.places[i].drop()
	d.places = slices.Delete(d.places, i, i+1)
	return true
}

// asks keeps a place from being given away while its question is answered. It is false if that is too late.
func (d *door) asks(p *place) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	p.asked = !p.dropped
	return p.asked
}

func (d *door) leave(p *place) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.places = slices.DeleteFunc(d.places, func(other *place) bool { return other == p })
}

// wrong counts a wrong code. During a pause nothing more is counted.
func (d *door) wrong(from netip.Prefix, now time.Time) verdict {
	d.mu.Lock()
	defer d.mu.Unlock()
	if now.Before(d.guesses[from].until) {
		return paused
	}
	maps.DeleteFunc(d.guesses, func(_ netip.Prefix, g guesses) bool { return now.Sub(g.last) >= forgetTime })
	g, known := d.guesses[from]
	if !known && len(d.guesses) >= maxAddresses {
		d.forgetOldest()
	}
	g.last = now
	g.wrong++
	begins := g.wrong >= maxWrong
	if begins {
		g.wrong, g.until = 0, now.Add(pauseTime)
	}
	d.guesses[from] = g
	if begins {
		return pauseBegins
	}
	return counted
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
