package pair

import (
	"errors"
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
	d, now := newDoor(), time.Now()
	for range 4 {
		d.wrong(at("192.0.2.1"), now)
	}
	if d.paused(at("192.0.2.1"), now) {
		t.Error("paused after four")
	}
	d.wrong(at("192.0.2.1"), now)
	if !d.paused(at("192.0.2.1"), now.Add(59*time.Second)) || d.paused(at("192.0.2.2"), now) {
		t.Error("five wrong codes must pause this address and no other")
	}
	now = now.Add(time.Minute)
	if d.paused(at("192.0.2.1"), now) {
		t.Error("still paused after a minute")
	}
	d.wrong(at("192.0.2.1"), now)
	if d.paused(at("192.0.2.1"), now) {
		t.Error("the count did not start again")
	}
}

func TestIPv6CountsPerNetwork(t *testing.T) {
	d, now := newDoor(), time.Now()
	for _, a := range []string{"2001:db8::1", "2001:db8::2", "2001:db8:0:0:1::", "2001:db8::4", "2001:db8::5"} {
		d.wrong(at(a), now)
	}
	if !d.paused(at("2001:db8::ffff"), now) || d.paused(at("2001:db8:0:1::1"), now) {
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
	d, now := newDoor(), time.Now()
	var leave []func()
	enter := func(a string) error {
		l, err := d.enter(at(a), now)
		if err == nil {
			leave = append(leave, l)
		}
		return err
	}
	for range maxPerAddress {
		if err := enter("192.0.2.1"); err != nil {
			t.Fatal(err)
		}
	}
	if err := enter("192.0.2.1"); !errors.Is(err, ErrBusy) {
		t.Errorf("one more from the same address: %v", err)
	}
	for i := range maxPairings - maxPerAddress {
		if err := enter(netip.AddrFrom4([4]byte{10, 0, 0, byte(i)}).String()); err != nil {
			t.Fatal(err)
		}
	}
	if err := enter("198.51.100.1"); !errors.Is(err, ErrBusy) {
		t.Errorf("one more in total: %v", err)
	}
	for _, l := range leave {
		l()
	}
	if err := enter("192.0.2.1"); err != nil || len(d.running) != 1 {
		t.Errorf("after all left: %v, %d addresses", err, len(d.running))
	}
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
		if h := call("paused", http.StatusTooManyRequests); h.Get("Retry-After") != "60" {
			t.Errorf("Retry-After is %q", h.Get("Retry-After"))
		}
		<-time.After(time.Minute)
		call("after the pause", http.StatusUpgradeRequired)
		<-time.After(9 * time.Minute)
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
