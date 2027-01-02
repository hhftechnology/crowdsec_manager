package events

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// take reads n events after the given one.
func take(t *testing.T, h *Hub, after uint64, n int) []Event {
	t.Helper()
	if n == 0 {
		return nil
	}
	var got []Event
	for e := range h.Follow(t.Context(), after) {
		if got = append(got, e); len(got) == n {
			break
		}
	}
	return got
}

// send sends events whose data is from, from+1 ... to.
func send(h *Hub, from, to int) {
	for i := from; i <= to; i++ {
		h.Send(Bans, "harbor", i)
	}
}

func data(events []Event) string {
	var all []any
	for _, e := range events {
		if e.Kind == Reload {
			all = append(all, Reload)
			continue
		}
		all = append(all, e.Data)
	}
	return fmt.Sprint(all...)
}

func numbers(from, to int) string {
	var all []any
	for i := from; i <= to; i++ {
		all = append(all, i)
	}
	return fmt.Sprint(all...)
}

func TestResumeMissesNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := NewHub(1000)
		start := h.Last()
		send(h, 1, 10)
		first := take(t, h, start, 3)
		rest := take(t, h, first[2].ID, 7)
		if got := data(slices.Concat(first, rest)); got != numbers(1, 10) {
			t.Errorf("got %s", got)
		}
		if e := rest[0]; e.Kind != Bans || e.Site != "harbor" || e.ID != start+4 {
			t.Errorf("event = %+v", e)
		}
		// Nothing comes twice: after the last one the reader waits for the next.
		go func() { time.Sleep(time.Hour); send(h, 11, 11) }()
		if got := data(take(t, h, rest[6].ID, 1)); got != "11" {
			t.Errorf("after the last one came %s", got)
		}
	})
}

// Between opening the stream and the first event a connection can break too.
func TestBrokenBeforeTheFirstEvent(t *testing.T) {
	h := NewHub(1000)
	opened := h.Last()
	send(h, 1, 2)
	if got := data(take(t, h, opened, 2)); got != numbers(1, 2) {
		t.Errorf("got %s", got)
	}
}

func TestSleptTooLong(t *testing.T) {
	h := NewHub(1000)
	send(h, 1, 1)
	seen := h.Last()
	send(h, 2, 2001)
	got := take(t, h, seen, 1)
	if data(got) != Reload || got[0].ID != h.Last() || got[0].Site != "" {
		t.Fatalf("got %+v, want reload with the newest id %d", got, h.Last())
	}
	// It goes on from there.
	go send(h, 2002, 2002)
	if got := data(take(t, h, got[0].ID, 1)); got != "2002" {
		t.Errorf("after the reload came %s", got)
	}
}

func TestExactlyWhatIsKept(t *testing.T) {
	h := NewHub(1000)
	start := h.Last()
	send(h, 1, 1001)
	if got := data(take(t, h, start+1, 1000)); got != numbers(2, 1001) {
		t.Errorf("1,000 missed events: got %.40s...", got)
	}
	if got := data(take(t, h, start, 1)); got != Reload {
		t.Errorf("1,001 missed events: got %s, want reload", got)
	}
}

// The ids of two runs must not meet, also when the clock stands still or was set back in between.
func TestServerRestarted(t *testing.T) {
	synctest.Test(t, func(t *testing.T) { // in here no time passes
		old := NewHub(1000)
		send(old, 1, 10)
		h := NewHub(1000)
		send(h, 1, 20)
		for _, after := range []uint64{0, old.Last(), h.Last() - 21, h.Last() + 1} {
			got := take(t, h, after, 1)
			if data(got) != Reload || got[0].ID != h.Last() {
				t.Errorf("after %d: got %+v, want reload", after, got)
			}
		}
	})
}

// A browser reads numbers exactly only up to 2^53.
func TestIDsFitInABrowser(t *testing.T) {
	for range 1000 {
		if last := NewHub(1).Last(); last == 0 || last > 1<<52 {
			t.Fatalf("the ids start at %d", last)
		}
	}
}

// One reader stops in the middle. The sender and the other reader go on, and it has to reload.
func TestSlowReaderDoesNotHoldOthers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := NewHub(1000)
		start := h.Last()
		var slow []Event
		resume, done := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(done)
			for e := range h.Follow(t.Context(), start) {
				slow = append(slow, e)
				if len(slow) == 1 {
					<-resume
				}
				if len(slow) == 3 {
					return
				}
			}
		}()
		for i := 1; i <= 101; i++ {
			send(h, i, i)
			if got := data(take(t, h, h.Last()-1, 1)); got != fmt.Sprint(i) {
				t.Fatalf("the quick reader got %s, want %d", got, i)
			}
			synctest.Wait()
		}
		close(resume)
		synctest.Wait()
		send(h, 102, 102)
		<-done
		if got, want := data(slow), fmt.Sprint(1, Reload, 102); got != want {
			t.Errorf("the slow reader got %s, want %s", got, want)
		}
	})
}

// 99 behind is still fine.
func TestALittleSlow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := NewHub(1000)
		var got []Event
		start := h.Last()
		go send(h, 1, 1)
		for e := range h.Follow(t.Context(), start) {
			if got = append(got, e); len(got) == 1 {
				send(h, 2, 100)
			}
			if len(got) == 100 {
				break
			}
		}
		if data(got) != numbers(1, 100) {
			t.Errorf("got %s", data(got))
		}
	})
}

// A full catch-up is no slow reader, also if something happens meanwhile.
func TestCatchUpWhileEventsArrive(t *testing.T) {
	h := NewHub(1000)
	start := h.Last()
	send(h, 1, 500)
	var got []Event
	for e := range h.Follow(t.Context(), start) {
		if got = append(got, e); len(got) == 10 {
			send(h, 501, 550)
		}
		if len(got) == 550 || e.Kind == Reload {
			break
		}
	}
	if data(got) != numbers(1, 550) {
		t.Errorf("got %d events, the last is %+v", len(got), got[len(got)-1])
	}
}

func TestFollowEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := NewHub(1000)
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		start := time.Now()
		for e := range h.Follow(ctx, h.Last()) {
			t.Errorf("got %+v", e)
		}
		if took := time.Since(start); took != time.Minute {
			t.Errorf("ended after %v", took)
		}
		// Also when there is more to read.
		send(h, 1, 5)
		for e := range h.Follow(ctx, h.Last()-5) {
			t.Errorf("got %+v although ctx had ended", e)
		}
	})
}

func TestSameSequenceTwice(t *testing.T) {
	h := NewHub(1000)
	events := h.Follow(t.Context(), h.Last())
	send(h, 1, 5)
	for range 2 {
		var got []Event
		for e := range events {
			if got = append(got, e); len(got) == 3 {
				break
			}
		}
		if data(got) != numbers(1, 3) {
			t.Errorf("got %s, want the same each time", data(got))
		}
	}
}

func TestKeepsAtLeastOne(t *testing.T) {
	h := NewHub(0)
	start := h.Last()
	send(h, 1, 1)
	if got := data(take(t, h, start, 1)); got != "1" {
		t.Errorf("got %s", got)
	}
}

func TestManyAtOnce(t *testing.T) {
	const senders, each, readers = 4, 20, 50
	h := NewHub(1000)
	start := h.Last()
	var wg sync.WaitGroup
	for range readers {
		wg.Go(func() {
			for i, e := range take(t, h, start, senders*each) {
				if e.ID != start+uint64(i)+1 {
					t.Errorf("event %d has id %d", i, e.ID-start)
					return
				}
			}
		})
	}
	for range senders {
		wg.Go(func() { send(h, 1, each) })
	}
	wg.Wait()
}
