package auth

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/store"
)

func newService(t *testing.T, db *store.DB) *Service {
	t.Helper()
	s, err := New(db, slog.New(slog.DiscardHandler), proxies())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// withPerson makes a person who can sign in with goodPassword.
func withPerson(t *testing.T, db *store.DB, name string, role Role) store.Person {
	t.Helper()
	hash, err := Hash(goodPassword)
	if err != nil {
		t.Fatal(err)
	}
	p, err := db.AddPerson(t.Context(), store.Person{Name: name, Role: int(role), Made: time.Now()}, hash)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func signIn(t *testing.T, s *Service, name, password string) string {
	t.Helper()
	id, err := s.SignIn(t.Context(), visitor(), name, password)
	if err != nil {
		t.Fatalf("sign in as %s: %v", name, err)
	}
	return id
}

func withSession(id string) *http.Request {
	r := httptest.NewRequest("GET", "/api/v1/me", nil)
	r.AddCookie(&http.Cookie{Name: "csm_session", Value: id})
	return r
}

func withToken(secret string) *http.Request {
	r := httptest.NewRequest("GET", "/api/v1/me", nil)
	r.Header.Set("Authorization", "Bearer "+secret)
	return r
}

func TestSignInAndOut(t *testing.T) {
	db := openDB(t, t.TempDir())
	s := newService(t, db)
	maya := withPerson(t, db, "Maya", Operator)
	id := signIn(t, s, "maya", goodPassword)
	p, ok := s.Who(withSession(id))
	if !ok || p.ID != maya.ID || p.Name != "Maya" || p.Role != Operator || p.Token != 0 {
		t.Fatalf("%+v %t", p, ok)
	}
	if err := s.SignOut(t.Context(), withSession(id)); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Who(withSession(id)); ok {
		t.Fatal("the session works after signing out")
	}
	if err := s.SignOut(t.Context(), httptest.NewRequest("DELETE", "/", nil)); err != nil {
		t.Fatalf("signing out without a session: %v", err)
	}
}

func TestWrongNameAndWrongPasswordLookTheSame(t *testing.T) {
	db := openDB(t, t.TempDir())
	s := newService(t, db)
	withPerson(t, db, "maya", Admin)
	if _, err := db.AddPerson(t.Context(), store.Person{Name: "nopassword", Role: 1, Made: time.Now()}, ""); err != nil {
		t.Fatal(err)
	}
	var first error
	for _, try := range [][2]string{{"maya", "wrong password here"}, {"nobody", goodPassword}, {"nopassword", goodPassword}} {
		before := argon.count.Load()
		_, err := s.SignIn(t.Context(), other(), try[0], try[1])
		if !errors.Is(err, ErrSignInFailed) {
			t.Fatalf("%q: %v", try[0], err)
		}
		if first == nil {
			first = err
		}
		if err.Error() != first.Error() {
			t.Errorf("%q: %q, the first said %q", try[0], err, first)
		}
		if n := argon.count.Load() - before; n != 1 {
			t.Errorf("%q: hashed %d times", try[0], n)
		}
	}
}

func TestWaitRefusesTheRightPasswordToo(t *testing.T) {
	db := openDB(t, t.TempDir())
	s := newService(t, db)
	withPerson(t, db, "maya", Admin)
	for range 5 {
		_, _ = s.SignIn(t.Context(), visitor(), "maya", "a wrong password")
	}
	before := argon.count.Load()
	_, err := s.SignIn(t.Context(), visitor(), "maya", goodPassword)
	w, ok := errors.AsType[*WaitError](err)
	if !ok || w.Wait <= 0 || w.Wait > time.Minute {
		t.Fatalf("%v", err)
	}
	if argon.count.Load() != before {
		t.Fatal("a refused try still hashed")
	}
	if !strings.Contains(err.Error(), "try again") {
		t.Fatalf("the answer doesn't say what to do: %v", err)
	}
}

func TestSignInMemory(t *testing.T) {
	db := openDB(t, t.TempDir())
	s := newService(t, db)
	for i := range 50 {
		withPerson(t, db, fmt.Sprint("person", i), Viewer)
	}
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	var peak atomic.Uint64
	stop := make(chan struct{})
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		var m runtime.MemStats
		for {
			runtime.ReadMemStats(&m)
			if m.HeapAlloc > peak.Load() {
				peak.Store(m.HeapAlloc)
			}
			select {
			case <-stop:
				return
			case <-time.After(2 * time.Millisecond):
			}
		}
	}()
	var wg sync.WaitGroup
	for i := range 50 {
		wg.Go(func() {
			r := netAddr(i)
			if _, err := s.SignIn(t.Context(), r, fmt.Sprint("person", i), goodPassword); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	close(stop)
	<-watched
	if grew := int64(peak.Load()) - int64(before.HeapAlloc); grew > 40<<20 {
		t.Fatalf("the heap grew by %d MB", grew>>20)
	} else {
		t.Logf("the heap grew by at most %d MB", grew>>20)
	}
}

func TestSessionEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		db := openDB(t, t.TempDir())
		s := newService(t, db)
		withPerson(t, db, "maya", Viewer)
		day := 24 * time.Hour

		// Each look at a session is a use, so each of these is looked at only on the days that count.
		once := signIn(t, s, "maya", goodPassword)
		never := signIn(t, s, "maya", goodPassword)
		daily := signIn(t, s, "maya", goodPassword)
		for d := 1; d < 30; d++ {
			time.Sleep(day)
			if _, ok := s.Who(withSession(daily)); !ok {
				t.Fatalf("a session used every day ended on day %d", d)
			}
			switch d {
			case 6:
				if _, ok := s.Who(withSession(once)); !ok {
					t.Fatal("a session unused for 6 days ended")
				}
			case 8:
				if _, ok := s.Who(withSession(never)); ok {
					t.Fatal("a session unused for 8 days works")
				}
			case 14:
				if _, ok := s.Who(withSession(once)); ok {
					t.Fatal("a session unused since day 6 works on day 14")
				}
			}
		}
		time.Sleep(day + time.Second)
		if _, ok := s.Who(withSession(daily)); ok {
			t.Fatal("a session works after 30 days in all")
		}
	})
}

func TestRoleChangeCountsAtOnce(t *testing.T) {
	db := openDB(t, t.TempDir())
	s := newService(t, db)
	maya := withPerson(t, db, "maya", Admin)
	id := signIn(t, s, "maya", goodPassword)
	if p, _ := s.Who(withSession(id)); p.Role != Admin {
		t.Fatalf("%+v", p)
	}
	if err := db.SetRole(t.Context(), maya.ID, int(Viewer)); err != nil {
		t.Fatal(err)
	}
	if p, ok := s.Who(withSession(id)); !ok || p.Role != Viewer {
		t.Fatalf("the next request still has the old role: %+v", p)
	}
}

func TestTokens(t *testing.T) {
	db := openDB(t, t.TempDir())
	s := newService(t, db)
	withPerson(t, db, "maya", Admin)
	maya := Person{ID: 1, Name: "maya", Role: Admin}
	if _, _, err := s.MakeToken(t.Context(), Person{Name: "maya", Role: Admin}, "nobody's", Viewer); !errors.Is(err, ErrBadToken) {
		t.Fatalf("a token of nobody: %v", err)
	}
	secret, tok, err := s.MakeToken(t.Context(), maya, "grafana", Viewer)
	if err != nil || !strings.HasPrefix(secret, "csm_") || len(secret) != 47 || tok.Name != "grafana" || tok.By != "maya" {
		t.Fatalf("%q %+v %v", secret, tok, err)
	}
	p, ok := s.Who(withToken(secret))
	if !ok || p.Role != Viewer || p.Name != "grafana" || p.Token != tok.ID || p.ID != 0 {
		t.Fatalf("%+v %t", p, ok)
	}
	list, more, err := s.Tokens(t.Context(), 0, 200)
	if err != nil || len(list) != 1 || list[0].ID != tok.ID || more {
		t.Fatalf("%+v %t %v", list, more, err)
	}
	_, _, _ = s.MakeToken(t.Context(), maya, "second", Viewer)
	if first, more, _ := s.Tokens(t.Context(), 0, 1); len(first) != 1 || !more {
		t.Fatalf("%+v %t", first, more)
	}
	for name, role := range map[string]Role{"": Viewer, "x": 0, "y": 4} {
		if _, _, err := s.MakeToken(t.Context(), maya, name, role); !errors.Is(err, ErrBadToken) {
			t.Errorf("%q %d: %v", name, role, err)
		}
	}
	if err := s.DeleteToken(t.Context(), tok.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Who(withToken(secret)); ok {
		t.Fatal("a deleted token works")
	}
}

func TestWhoRefusesWhatItCantRead(t *testing.T) {
	db := openDB(t, t.TempDir())
	s := newService(t, db)
	withPerson(t, db, "maya", Admin)
	id := signIn(t, s, "maya", goodPassword)
	secret, _, _ := s.MakeToken(t.Context(), Person{ID: 1, Name: "maya", Role: Admin}, "phone", Admin)
	bad := []*http.Request{
		httptest.NewRequest("GET", "/", nil),
		withSession(""), withSession("x"), withSession(id + "A"), withSession(id[:len(id)-1] + "!"),
		withToken(""), withToken(strings.TrimPrefix(secret, "csm_")), withToken("csm_" + id), withToken(secret + "A"),
	}
	basic := withToken(secret)
	basic.Header.Set("Authorization", "Basic "+secret)
	bad = append(bad, basic)
	// A wrong header is not made up for by a right cookie.
	both := withSession(id)
	both.Header.Set("Authorization", "Bearer nonsense")
	bad = append(bad, both)
	for i, r := range bad {
		if p, ok := s.Who(r); ok {
			t.Errorf("request %d is let in as %+v", i, p)
		}
	}
}

func TestCookie(t *testing.T) {
	db := openDB(t, t.TempDir())
	s := newService(t, db)
	r := httptest.NewRequest("POST", "/api/v1/session", nil)
	r.RemoteAddr = "203.0.113.5:4000"
	c := s.Cookie(r, "the-id")
	if c.Name != "csm_session" || c.Value != "the-id" || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.MaxAge != 30*24*3600 {
		t.Fatalf("%+v", c)
	}
	r.RemoteAddr = "192.168.1.20:4000"
	if c := s.Cookie(r, "the-id"); c.Secure {
		t.Fatal("Secure over plain HTTP at home: the browser would drop it")
	}
	if c := s.EndCookie(r); c.Name != "csm_session" || c.MaxAge >= 0 || c.Value != "" {
		t.Fatalf("%+v", c)
	}
}

func TestStolenDatabaseHoldsNoKeys(t *testing.T) {
	dir := t.TempDir()
	db := openDB(t, dir)
	s := newService(t, db)
	withPerson(t, db, "maya", Admin)
	id := signIn(t, s, "maya", goodPassword)
	secret, _, _ := s.MakeToken(t.Context(), Person{ID: 1, Name: "maya", Role: Admin}, "phone", Admin)
	if _, ok := s.Who(withSession(id)); !ok {
		t.Fatal("the session doesn't work")
	}
	var files []byte
	_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			b, _ := os.ReadFile(path)
			files = append(files, b...)
		}
		return nil
	})
	rawID, _ := base64.RawURLEncoding.DecodeString(id)
	rawToken, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(secret, "csm_"))
	for name, key := range map[string][]byte{"session": []byte(id), "session bytes": rawID, "token": []byte(secret), "token bytes": rawToken, "password": []byte(goodPassword)} {
		if len(key) < 20 {
			t.Fatalf("%s: too short to test", name)
		}
		if bytes.Contains(files, key) {
			t.Errorf("the %s is in the files", name)
		}
	}
}

func netAddr(i int) netip.Addr { return netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}) }

func TestVisitorBehindAProxy(t *testing.T) {
	s := newService(t, openDB(t, t.TempDir()))
	r := httptest.NewRequest("POST", "/api/v1/session", nil)
	r.RemoteAddr = "10.0.0.2:443"
	r.Header.Set("X-Forwarded-For", "203.0.113.9")
	if got := s.Visitor(r); got != visitor() {
		t.Fatalf("%v", got)
	}
}

func TestBrokenDatabaseLetsNobodyIn(t *testing.T) {
	db, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := newService(t, db)
	withPerson(t, db, "maya", Admin)
	id := signIn(t, s, "maya", goodPassword)
	secret, _, _ := s.MakeToken(t.Context(), Person{ID: 1, Name: "maya", Role: Admin}, "phone", Admin)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Who(withSession(id)); ok {
		t.Error("a session is taken without the database")
	}
	if _, ok := s.Who(withToken(secret)); ok {
		t.Error("a token is taken without the database")
	}
	if _, err := s.SignIn(t.Context(), visitor(), "maya", goodPassword); err == nil || errors.Is(err, ErrSignInFailed) {
		t.Errorf("sign-in without the database: %v", err)
	}
	if _, err := s.Start(t.Context(), Person{ID: 1}); err == nil {
		t.Error("a session was started without the database")
	}
	if _, _, err := s.MakeToken(t.Context(), Person{ID: 1, Name: "maya", Role: Admin}, "x", Viewer); err == nil {
		t.Error("a token was made without the database")
	}
	if _, err := NewSetup(t.Context(), db, slog.New(slog.DiscardHandler)); err == nil {
		t.Error("a setup started without the database")
	}
}

func TestGuessesSentAtOnceStillWait(t *testing.T) {
	db := openDB(t, t.TempDir())
	s := newService(t, db)
	withPerson(t, db, "maya", Admin)
	before := argon.count.Load()
	var wg sync.WaitGroup
	for range 60 {
		wg.Go(func() { _, _ = s.SignIn(t.Context(), visitor(), "maya", "a wrong password") })
	}
	wg.Wait()
	if n := argon.count.Load() - before; n > 5 {
		t.Fatalf("60 guesses at once were checked %d times", n)
	}
	for range 5 {
		_, _ = s.SignIn(t.Context(), visitor(), "maya", "a wrong password")
	}
	var in atomic.Int64
	for i := range 30 {
		wg.Go(func() {
			pw := "a wrong password"
			if i == 15 {
				pw = goodPassword
			}
			if _, err := s.SignIn(t.Context(), visitor(), "maya", pw); err == nil {
				in.Add(1)
			}
		})
	}
	wg.Wait()
	if in.Load() != 0 {
		t.Fatal("the right password got in during the wait")
	}
}

func TestTokenRoleFollowsItsMaker(t *testing.T) {
	db := openDB(t, t.TempDir())
	s := newService(t, db)
	maya := withPerson(t, db, "maya", Admin)
	ben := withPerson(t, db, "ben", Admin)
	by := Person{ID: maya.ID, Name: "maya", Role: Admin}
	secret, tok, err := s.MakeToken(t.Context(), by, "backup", Admin)
	if err != nil || tok.By != "maya" {
		t.Fatalf("%+v %v", tok, err)
	}
	if _, _, err := s.MakeToken(t.Context(), Person{Name: "backup", Role: Admin, Token: tok.ID}, "more", Admin); !errors.Is(err, ErrBadToken) {
		t.Fatalf("a token made a token: %v", err)
	}
	if err := db.SetRole(t.Context(), maya.ID, int(Viewer)); err != nil {
		t.Fatal(err)
	}
	if p, ok := s.Who(withToken(secret)); !ok || p.Role != Viewer {
		t.Fatalf("the token kept more than its maker has: %+v", p)
	}
	_ = db.SetRole(t.Context(), maya.ID, int(Admin))
	bens, _, _ := s.MakeToken(t.Context(), Person{ID: ben.ID, Name: "ben", Role: Admin}, "ben's", Viewer)
	if _, _, err := ResetAdmin(t.Context(), db, "maya"); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Who(withToken(secret)); ok {
		t.Fatal("a token of the reset admin still works")
	}
	if _, ok := s.Who(withToken(bens)); !ok {
		t.Fatal("reset-admin took the token of someone else")
	}
}

func TestHashQueueIsShort(t *testing.T) {
	argon.turn <- struct{}{} // as if a hash ran all along
	var wg sync.WaitGroup
	var busy, gaveUp atomic.Int64
	ctx, cancel := context.WithCancel(t.Context())
	for range 3 * mostWaiting {
		wg.Go(func() {
			_, err := hash(ctx, goodPassword)
			switch {
			case errors.Is(err, ErrBusy):
				busy.Add(1)
			case errors.Is(err, context.Canceled):
				gaveUp.Add(1)
			default:
				t.Errorf("%v", err)
			}
		})
	}
	for busy.Load() < 2*mostWaiting {
		time.Sleep(time.Millisecond)
	}
	cancel()
	wg.Wait()
	<-argon.turn
	if busy.Load() != 2*mostWaiting || gaveUp.Load() != mostWaiting {
		t.Fatalf("%d refused, %d gave up", busy.Load(), gaveUp.Load())
	}
}

func TestSmallThingsOfSigningIn(t *testing.T) {
	db := openDB(t, t.TempDir())
	s := newService(t, db)
	withPerson(t, db, "maya", Admin)
	signIn(t, s, " maya ", goodPassword)
	secret, _, _ := s.MakeToken(t.Context(), Person{ID: 1, Name: "maya", Role: Admin}, "phone", Admin)
	r := withToken("")
	r.Header.Set("Authorization", "bearer "+secret)
	if _, ok := s.Who(r); !ok {
		t.Fatal("bearer in small letters is refused")
	}
	for _, name := range []string{strings.Repeat("m", 101)} {
		if _, err := s.SignIn(t.Context(), other(), name, goodPassword); !errors.Is(err, ErrSignInFailed) {
			t.Fatalf("a long name: %v", err)
		}
	}
	if _, err := s.SignIn(t.Context(), netAddr(9), "maya", strings.Repeat("p", 4097)); !errors.Is(err, ErrSignInFailed) {
		t.Fatalf("a long password: %v", err)
	}
}

func TestLongNamesDontPushOutWhoWaits(t *testing.T) {
	db := openDB(t, t.TempDir())
	s := newService(t, db)
	s.limit = NewLimiter(50)
	withPerson(t, db, "admin", Admin)
	for range 5 {
		_, _ = s.SignIn(t.Context(), visitor(), "admin", "a wrong password")
	}
	for i := range 2000 {
		from := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, byte(i >> 8), byte(i), 15: 1})
		for range 5 { // each one waits, as the name that should be kept does
			_, _ = s.SignIn(t.Context(), from, strings.Repeat("x", 100)+fmt.Sprint(i), "a wrong password")
		}
	}
	if _, err := s.SignIn(t.Context(), other(), "admin", goodPassword); err == nil {
		t.Fatal("the right password got in during the wait, after a flood of long names")
	}
}

func TestBlankNameCostsNoHash(t *testing.T) {
	s := newService(t, openDB(t, t.TempDir()))
	before := argon.count.Load()
	for range 6 {
		if _, err := s.SignIn(t.Context(), visitor(), "   ", goodPassword); !errors.Is(err, ErrSignInFailed) && err != nil {
			if _, ok := errors.AsType[*WaitError](err); !ok {
				t.Fatal(err)
			}
		}
	}
	if n := argon.count.Load() - before; n != 0 {
		t.Fatalf("a blank name was hashed %d times", n)
	}
	// Long names from a fresh address don't wait for the blank name's record.
	if _, err := s.SignIn(t.Context(), other(), strings.Repeat("x", 101), goodPassword); !errors.Is(err, ErrSignInFailed) {
		t.Fatalf("%v", err)
	}
}

func TestAKnownBrowserGetsInWhileOthersLockTheName(t *testing.T) {
	db := openDB(t, t.TempDir())
	s := newService(t, db)
	withPerson(t, db, "maya", Admin)
	withPerson(t, db, "ben", Viewer)
	first, err := s.SignInWith(t.Context(), visitor(), "", "maya", goodPassword)
	if err != nil || first.Session == "" || first.Device == "" {
		t.Fatalf("%+v %v", first, err)
	}
	bens, _ := s.SignInWith(t.Context(), other(), "", "ben", goodPassword)
	for i := range 5 { // someone locks maya's name from addresses of their own
		_, _ = s.SignIn(t.Context(), netAddr(100+i), "maya", "a wrong password")
	}
	if _, err := s.SignIn(t.Context(), visitor(), "maya", goodPassword); err == nil {
		t.Fatal("a browser without the cookie got past the name's wait")
	}
	again, err := s.SignInWith(t.Context(), visitor(), first.Device, "maya", goodPassword)
	if err != nil || again.Device == "" || again.Device == first.Device {
		t.Fatalf("maya's own browser is kept out, or kept its old cookie: %+v %v", again, err)
	}
	// Each sign-in gives a new cookie, for a year from then, and the old one counts no more.
	if _, err := s.SignInWith(t.Context(), visitor(), first.Device, "maya", goodPassword); err == nil {
		t.Fatal("a cookie that was replaced still got past the name's wait")
	}
	first = again
	// The cookie of another person, or one made up, helps nobody.
	for _, device := range []string{bens.Device, strings.Repeat("A", 43), "nonsense"} {
		if _, err := s.SignInWith(t.Context(), visitor(), device, "maya", goodPassword); err == nil {
			t.Fatalf("the cookie %q got past the name's wait", device)
		}
	}
	// A browser that carried someone else's cookie is noted as maya's own once she signs in.
	fresh := newService(t, db)
	mine, err := fresh.SignInWith(t.Context(), netAddr(50), bens.Device, "maya", goodPassword)
	if err != nil || mine.Device == "" || mine.Device == bens.Device {
		t.Fatalf("%+v %v", mine, err)
	}
	raw, _ := decode(mine.Device)
	if who, err := db.DeviceOf(t.Context(), hashOf(raw), time.Now().Add(-time.Hour)); err != nil || who != 1 {
		t.Fatalf("the new cookie is noted for %d: %v", who, err)
	}
	// A known browser that guesses waits by itself.
	for range 5 {
		_, _ = s.SignInWith(t.Context(), other(), first.Device, "maya", "a wrong password")
	}
	if _, err := s.SignInWith(t.Context(), other(), first.Device, "maya", goodPassword); err == nil {
		t.Fatal("five failures from a known browser didn't make it wait")
	}
}

func TestDeviceCookie(t *testing.T) {
	s := newService(t, openDB(t, t.TempDir()))
	r := httptest.NewRequest("POST", "/api/v1/session", nil)
	r.RemoteAddr = "203.0.113.5:4000"
	c := s.DeviceCookie(r, "the-device")
	if c.Name != "csm_device" || c.Path != "/api/v1/session" || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode || c.MaxAge != 365*24*3600 {
		t.Fatalf("%+v", c)
	}
	r.AddCookie(c)
	if got := s.Device(r); got != "the-device" {
		t.Fatalf("%q", got)
	}
}
