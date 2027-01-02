// Package events tells everyone who is watching that something changed. It keeps the newest events, so
// that a reader who comes back after a break gets what was missed, or is told to load everything again.
package events

import (
	"context"
	"iter"
	"math/rand/v2"
	"sync"
)

// The kinds of events.
const (
	Bans       = "bans"
	Site       = "site"
	Allowlists = "allowlists"
	// Reload comes from the hub itself and has no site and no data: events are missing, so what the
	// reader shows can be old and must be loaded again.
	Reload = "reload"
)

// tooSlow is how far behind a reader may fall before it has to reload.
const tooSlow = 100

// Event says what changed, not what it is now. All readers share Data, so nobody may change it.
type Event struct {
	ID   uint64
	Kind string
	Site string
	Data any
}

// Hub passes events on to any number of readers. Nobody waits for a reader: each one reads at its own
// pace from the same events.
type Hub struct {
	mu   sync.Mutex
	kept []Event // the event with id n is at n % len(kept)
	last uint64
	next chan struct{} // closed when the next event is there
	from uint64        // the id before the first event
}

// NewHub keeps the newest keep events, at least one. The ids go on from a random number, so that an id
// from before a restart is recognised. The time would not do: a clock can be set back.
func NewHub(keep int) *Hub {
	start := 1 + rand.Uint64N(1<<52) //nolint:gosec // no secret; a browser reads numbers exactly up to 2^53
	return &Hub{kept: make([]Event, max(1, keep)), last: start, from: start, next: make(chan struct{})}
}

// Last is the id of the newest event. A new reader follows from there. Give it that id at once, or a
// break before the first event loses what came meanwhile.
func (h *Hub) Last() uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.last
}

// Send tells all readers and never waits for one.
func (h *Hub) Send(kind, site string, data any) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.last++
	h.kept[h.last%uint64(len(h.kept))] = Event{ID: h.last, Kind: kind, Site: site, Data: data}
	close(h.next)
	h.next = make(chan struct{})
}

// Follow gives every event after the one with the id after, and waits for more until ctx ends. If some
// of them are gone, because the break was too long, the server was restarted or the reader is too slow,
// a Reload comes in their place. It carries the newest id, and the events after that follow. Only
// events that come while it runs make a reader too slow, so use one Follow for a whole connection.
func (h *Hub) Follow(ctx context.Context, after uint64) iter.Seq[Event] {
	return func(yield func(Event) bool) {
		seen := after
		missed := h.Last() // up to here it catches up, and may be further behind
		for ctx.Err() == nil {
			e, next := h.after(seen, missed)
			if next != nil {
				select {
				case <-next:
				case <-ctx.Done():
				}
				continue
			}
			if !yield(e) {
				return
			}
			seen = e.ID
		}
	}
}

// after returns the event to give to a reader who has seen the event seen, or a channel that is closed
// when there is one.
func (h *Hub) after(seen, missed uint64) (Event, <-chan struct{}) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if seen == h.last {
		return Event{}, h.next
	}
	behind := h.last - seen
	if seen < h.from || seen > h.last || behind > uint64(len(h.kept)) || (seen >= missed && behind >= tooSlow) {
		return Event{ID: h.last, Kind: Reload}, nil
	}
	return h.kept[(seen+1)%uint64(len(h.kept))], nil
}
