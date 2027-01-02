package auth

import (
	"fmt"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func visitor() netip.Addr { return netip.MustParseAddr("203.0.113.9") }
func other() netip.Addr   { return netip.MustParseAddr("198.51.100.4") }
func t0() time.Time       { return time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC) }

func TestSlowDownDoubles(t *testing.T) {
	l := NewLimiter(100)
	now := t0()
	for i := range 4 {
		l.Fail(now, visitor(), "maya")
		now = now.Add(time.Second)
		if w := l.Wait(now, visitor(), "maya"); w != 0 {
			t.Fatalf("after %d failures: wait %v", i+1, w)
		}
	}
	for _, want := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 15 * time.Minute, 15 * time.Minute} {
		l.Fail(now, visitor(), "maya")
		if w := l.Wait(now, visitor(), "maya"); w != want {
			t.Fatalf("wait %v, want %v", w, want)
		}
		now = now.Add(want)
		if w := l.Wait(now, visitor(), "maya"); w != 0 {
			t.Fatalf("still waiting after %v: %v", want, w)
		}
	}
	// 15 quiet minutes later it starts again from nothing.
	now = now.Add(15 * time.Minute)
	l.Fail(now, visitor(), "maya")
	if w := l.Wait(now, visitor(), "maya"); w != 0 {
		t.Fatalf("the past is held against a new try: %v", w)
	}
}

func TestSlowDownPerAddressOrName(t *testing.T) {
	l := NewLimiter(100)
	for i := range 5 {
		l.Fail(t0(), visitor(), fmt.Sprintf("name-%d", i)) // one address guesses five names
	}
	if w := l.Wait(t0(), visitor(), "anyone"); w != time.Minute {
		t.Fatalf("the guessing address waits %v", w)
	}
	if w := l.Wait(t0(), other(), "name-1"); w != 0 {
		t.Fatalf("another address with one of those names waits %v", w)
	}
	for _, from := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5"} {
		l.Fail(t0(), netip.MustParseAddr(from), "Ben") // five addresses guess one name
	}
	if w := l.Wait(t0(), other(), "ben"); w != time.Minute {
		t.Fatalf("the guessed name, in other letters, waits %v", w)
	}
	l.Forget("BEN")
	if w := l.Wait(t0(), other(), "ben"); w != 0 {
		t.Fatalf("after a right password the name still waits %v", w)
	}
}

func TestSlowDownCoversANetworkOfIPv6(t *testing.T) {
	l := NewLimiter(100)
	for i := range 5 {
		l.Fail(t0(), netip.MustParseAddr(fmt.Sprintf("2001:db8:1:2::%x", i+1)), fmt.Sprintf("n%d", i))
	}
	if w := l.Wait(t0(), netip.MustParseAddr("2001:db8:1:2:ffff::1"), "x"); w != time.Minute {
		t.Fatalf("a new address in the same /64 waits %v", w)
	}
	if w := l.Wait(t0(), netip.MustParseAddr("2001:db8:1:3::1"), "x"); w != 0 {
		t.Fatalf("the next /64 waits %v", w)
	}
}

func TestSlowDownIsPerVisitor(t *testing.T) {
	l := NewLimiter(100)
	from := func(addr string) netip.Addr {
		r := httptest.NewRequest("POST", "/api/v1/session", nil)
		r.RemoteAddr = "10.0.0.2:443" // both come through the same proxy
		r.Header.Set("X-Forwarded-For", addr)
		return VisitorAddress(r, proxies())
	}
	for i := range 5 {
		l.Fail(t0(), from("203.0.113.9"), fmt.Sprintf("guess-%d", i))
	}
	if w := l.Wait(t0(), from("203.0.113.9"), "maya"); w == 0 {
		t.Fatal("the guessing visitor may go on")
	}
	if w := l.Wait(t0(), from("198.51.100.4"), "maya"); w != 0 {
		t.Fatalf("the other visitor behind the same proxy waits %v", w)
	}
}

func TestLimiterStaysSmall(t *testing.T) {
	l := NewLimiter(1000)
	now := t0()
	for i := range 100_000 {
		l.Fail(now, netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), fmt.Sprint(i))
		if i%10_000 == 0 {
			now = now.Add(time.Minute)
		}
	}
	if a, n := len(l.byAddress), len(l.byName); a > 1000 || n > 1000 {
		t.Fatalf("%d addresses and %d names are kept", a, n)
	}
	// Records that are over go first.
	now = now.Add(time.Hour)
	for i := range 3 {
		l.Fail(now, visitor(), fmt.Sprint("fresh", i))
	}
	l.Fail(now, visitor(), "fresh-3")
	l.Fail(now, visitor(), "fresh-4")
	if w := l.Wait(now, visitor(), "x"); w != time.Minute {
		t.Fatalf("a full limiter forgot a live record: wait %v", w)
	}
}

func TestLongNamesAreKeptShort(t *testing.T) {
	l := NewLimiter(100)
	long := strings.Repeat("x", 1<<20)
	l.Fail(t0(), visitor(), long)
	for k := range l.byName {
		if len(k) > 32 {
			t.Fatalf("a name is kept as %d bytes", len(k))
		}
	}
}

func TestFullLimiterKeepsWhoWaits(t *testing.T) {
	l := NewLimiter(50)
	now := t0()
	for i := range 49 {
		l.Fail(now, netip.AddrFrom4([4]byte{10, 1, 0, byte(i)}), fmt.Sprint("old", i))
	}
	for i := range 5 {
		l.Fail(now, netip.AddrFrom4([4]byte{10, 2, 0, byte(i)}), "owner")
	}
	for i := range 200 {
		l.Fail(now, netip.AddrFrom4([4]byte{10, 3, byte(i >> 8), byte(i)}), fmt.Sprint("flood", i))
	}
	if w := l.Wait(now, other(), "owner"); w == 0 {
		t.Fatal("a flood of names pushed out a name that waits")
	}
}

func TestOneTryAtATime(t *testing.T) {
	l := NewLimiter(100)
	done, wait := l.Begin(t0(), visitor(), "maya")
	if wait != 0 {
		t.Fatalf("first try waits %v", wait)
	}
	if _, w := l.Begin(t0(), visitor(), "ben"); w == 0 {
		t.Fatal("a second try from the same address ran at the same time")
	}
	if _, w := l.Begin(t0(), other(), "MAYA"); w == 0 {
		t.Fatal("a second try for the same name ran at the same time")
	}
	if _, w := l.Begin(t0(), other(), "ben"); w != 0 {
		t.Fatalf("another visitor with another name waits %v", w)
	}
	done(tryFailed)
	again, w := l.Begin(t0(), visitor(), "maya")
	if w != 0 {
		t.Fatalf("after the first try ended: %v", w)
	}
	again(tryOK)
}
