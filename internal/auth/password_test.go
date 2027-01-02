package auth

import (
	"errors"
	"strings"
	"sync"
	"testing"
)

func TestHashAndCheck(t *testing.T) {
	a, err := Hash("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(a, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Fatalf("not the agreed format: %s", a)
	}
	b, _ := Hash("correct horse battery")
	if a == b {
		t.Fatal("two hashes of one password are the same: no salt")
	}
	if !Check(a, "correct horse battery") || !Check(b, "correct horse battery") {
		t.Fatal("the right password is refused")
	}
	for _, wrong := range []string{"correct horse batterY", "", "correct horse battery "} {
		if Check(a, wrong) {
			t.Errorf("%q is taken", wrong)
		}
	}
	for _, broken := range []string{"", "$argon2id$v=19$m=19456,t=2,p=1$", "$argon2i$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$aGFzaA", a[:len(a)-3],
		"$argon2id$v=19$m=4194304,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA$" + a[len(a)-43:], "$argon2id$v=18$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA$" + a[len(a)-43:]} {
		if Check(broken, "correct horse battery") {
			t.Errorf("a broken hash is taken: %q", broken)
		}
	}
}

func TestPasswordLength(t *testing.T) {
	for pw, want := range map[string]error{
		"elevenchars":  ErrShortPassword,
		"twelve chars": nil,
		"ääääääääääää": nil, // 12 letters, 24 bytes
		"äääääääääää":  ErrShortPassword,
	} {
		if err := checkPassword(pw); !errors.Is(err, want) {
			t.Errorf("%q: %v, want %v", pw, err, want)
		}
	}
}

func TestHashingIsOneAtATime(t *testing.T) {
	argon.peak.Store(0)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() { _, _ = Hash("twelve chars") })
	}
	wg.Wait()
	if p := argon.peak.Load(); p != 1 {
		t.Fatalf("%d hashes ran at once", p)
	}
}
