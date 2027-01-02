package pair

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/store"
)

func at(s string) netip.Prefix { return block(netip.MustParseAddr(s)) }

func TestPause(t *testing.T) {
	d, now, a := newDoor(), time.Now(), at("192.0.2.1")
	for range 4 {
		if d.wrong(a, now) != counted {
			t.Error("the first four only count")
		}
	}
	if got := d.wrong(a, now); got != pauseBegins {
		t.Errorf("the fifth: %v", got)
	}
	if got := d.wrong(a, now.Add(59*time.Second)); got != paused || d.wrong(at("192.0.2.2"), now) != counted {
		t.Error("five wrong codes must pause this address and no other")
	}
	now = now.Add(time.Minute)
	if got := d.wrong(a, now); got != counted {
		t.Errorf("after a minute the count starts again, got %v", got)
	}
}

func TestWrongCodesAreForgotten(t *testing.T) {
	d, now, a := newDoor(), time.Now(), at("192.0.2.1")
	for range 20 {
		if d.wrong(a, now) != counted {
			t.Fatal("rare mistakes add up to a pause")
		}
		now = now.Add(15 * time.Minute)
	}
	d.wrong(at("192.0.2.2"), now)
	if len(d.guesses) != 1 {
		t.Errorf("%d addresses are remembered, want only the new one", len(d.guesses))
	}
}

func TestIPv6CountsPerNetwork(t *testing.T) {
	d, now := newDoor(), time.Now()
	for _, a := range []string{"2001:db8::1", "2001:db8::2", "2001:db8:0:0:1::", "2001:db8::4", "2001:db8::5"} {
		d.wrong(at(a), now)
	}
	if d.wrong(at("2001:db8::ffff"), now) != paused || d.wrong(at("2001:db8:0:1::1"), now) != counted {
		t.Error("a /64 counts as one address")
	}
	if at("::ffff:192.0.2.1") != at("192.0.2.1") || at("fe80::1%eth0") != at("fe80::1") {
		t.Error("two spellings of one address count apart")
	}
}

func TestGuessesAreBounded(t *testing.T) {
	d, now := newDoor(), time.Now()
	for i := range maxAddresses + 100 {
		d.wrong(at(netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}).String()), now.Add(time.Duration(i)*time.Millisecond))
	}
	if len(d.guesses) > maxAddresses {
		t.Errorf("%d addresses are remembered", len(d.guesses))
	}
	if _, kept := d.guesses[at("10.0.0.0")]; kept {
		t.Error("the oldest was kept and a newer one forgotten")
	}
}

func TestTooManyPairings(t *testing.T) {
	d := newDoor()
	dropped := map[string]bool{}
	enter := func(name, a string) *place {
		t.Helper()
		p, err := d.enter(at(a), func() { dropped[name] = true })
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return p
	}
	oldest := enter("asked", "192.0.2.1")
	if !d.asks(oldest) {
		t.Fatal("the first is gone already")
	}
	first := enter("silent", "192.0.2.1")
	for i := range maxPerAddress - 2 {
		enter(fmt.Sprint("same ", i), "192.0.2.1")
	}
	enter("one more from there", "192.0.2.1")
	if !dropped["silent"] || len(dropped) != 1 || d.asks(first) {
		t.Errorf("dropped %v, want the oldest of this address that has not asked", dropped)
	}
	d.leave(first) // its own goroutine ends later; that must not free a second place
	for i := range maxPairings - maxPerAddress {
		enter(fmt.Sprint("other ", i), netip.AddrFrom4([4]byte{10, 0, 0, byte(i)}).String())
	}
	enter("one more in total", "198.51.100.1")
	if !dropped["same 0"] || len(dropped) != 2 || len(d.places) != maxPairings {
		t.Errorf("dropped %v, %d places", dropped, len(d.places))
	}
	for _, p := range d.places {
		d.asks(p)
	}
	for _, a := range []string{"198.51.100.2", "192.0.2.1"} {
		if _, err := d.enter(at(a), nil); !errors.Is(err, ErrBusy) {
			t.Errorf("all are being answered: %v", err)
		}
	}
	d.leave(oldest)
	enter("after one left", "198.51.100.2")
}

// Refused before the connection is taken over: the answer is a plain one.
func TestRefusedBeforeTheUpgrade(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		db, err := store.Open(t.Context(), t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = db.Close() }()
		m := NewManager(t.Context(), db, newKey(t), peer, slog.New(slog.DiscardHandler))
		call := func(what string, status int) http.Header {
			t.Helper()
			w := httptest.NewRecorder()
			r := httptest.NewRequest("GET", "/helper/pair", nil)
			r.RemoteAddr = "192.0.2.1:1234"
			m.ServeHTTP(w, r)
			if w.Code != status {
				t.Errorf("%s: status %d, want %d", what, w.Code, status)
			}
			return w.Header()
		}
		call("no code", http.StatusConflict)
		if _, _, err := m.NewCode(t.Context(), "test", ""); err != nil {
			t.Fatal(err)
		}
		call("a code", http.StatusUpgradeRequired) // it was let through, and then it is no WebSocket
		for range 5 {
			m.door.wrong(at("192.0.2.1"), time.Now())
		}
		call("paused, but its next code may be right", http.StatusUpgradeRequired)
		for i := range maxPairings {
			p, err := m.door.enter(at(netip.AddrFrom4([4]byte{10, 0, 0, byte(i)}).String()), nil)
			if err != nil || !m.door.asks(p) {
				t.Fatal(err)
			}
			defer m.door.leave(p)
		}
		if h := call("all places are taken", http.StatusServiceUnavailable); h.Get("Retry-After") != "60" {
			t.Errorf("Retry-After is %q", h.Get("Retry-After"))
		}
		m.door = newDoor()
		<-time.After(10 * time.Minute)
		call("the code has expired", http.StatusConflict)
	})
}

func TestNamesForHelpers(t *testing.T) {
	s := newSite(t)
	for _, bad := range []string{"12", "a\nb", "   "} {
		if _, _, err := s.NewCode(t.Context(), "test", bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	s.code(t, "cabin 2")
}
