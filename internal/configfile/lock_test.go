package configfile

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// slow returns steps whose check takes a minute.
func slow() Steps {
	ok := func(context.Context) error { return nil }
	return Steps{Check: func(context.Context) error { time.Sleep(time.Minute); return nil }, Reload: ok, Health: ok}
}

func TestTwoChangesSameSite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, path, folder := setup(t)
		all, d, start := NewEditors(folder), &disk{}, time.Now()
		first := make(chan error, 1)
		go func() {
			first <- site(t, all, "harbor").Write(t.Context(), on(d, path), Version([]byte("old")), []byte("first"), slow())
		}()
		synctest.Wait()
		// Both people had opened the same version.
		err := site(t, all, "harbor").Write(t.Context(), on(d, path), Version([]byte("old")), []byte("second"), slow())
		if waited := time.Since(start); !errors.Is(err, ErrChanged) || waited != time.Minute+4*time.Second {
			t.Errorf("err = %v after %v, want ErrChanged when the first is done", err, waited)
		}
		if err := <-first; err != nil || read(t, path) != "first" {
			t.Errorf("first: %v, file = %q", err, read(t, path))
		}
	})
}

func TestTwoSitesDoNotWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, path, folder := setup(t)
		other := filepath.Join(t.TempDir(), "app.yml")
		put(t, other, "old")
		all, start, done := NewEditors(folder), time.Now(), make(chan error, 2)
		for slug, file := range map[string]string{"harbor": path, "cabin": other} {
			go func() {
				done <- site(t, all, slug).Write(t.Context(), on(&disk{}, file), Version([]byte("old")), []byte("new"), slow())
			}()
		}
		for range 2 {
			if err := <-done; err != nil {
				t.Error(err)
			}
		}
		if took := time.Since(start); took != time.Minute+4*time.Second {
			t.Errorf("both took %v, want the time of one", took)
		}
	})
}

func TestPageClosedWhileWaiting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, path, _ := setup(t)
		d, first := &disk{}, make(chan error, 1)
		go func() {
			first <- e.Write(t.Context(), on(d, path), Version([]byte("old")), []byte("first"), slow())
		}()
		synctest.Wait()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		start := time.Now()
		err := e.Write(ctx, on(d, path), Version([]byte("old")), []byte("second"), slow())
		if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != time.Second {
			t.Errorf("err = %v after %v", err, time.Since(start))
		}
		if err := <-first; err != nil || d.writes != 1 {
			t.Errorf("first: %v, %d writes", err, d.writes)
		}
	})
}

func TestSiteNames(t *testing.T) {
	all := NewEditors(t.TempDir())
	for _, slug := range []string{"", ".", "..", "../x", "a/b", "/etc", `a\b`, "a\x00b", "a\nb", " ", "Harbor", "\xff", strings.Repeat("a", 64)} {
		if _, err := all.Site(slug); err == nil {
			t.Errorf("site %q was accepted", slug)
		}
	}
	for _, slug := range []string{"harbor", "site-2", "9", strings.Repeat("a", 63)} {
		if _, err := all.Site(slug); err != nil {
			t.Error(err)
		}
	}
}
