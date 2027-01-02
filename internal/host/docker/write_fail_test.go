package docker

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

// failing is an engine where a command fails the first times it is run.
func failing(t *testing.T, command string, times int) (*engine, *box) {
	e := newEngine(t)
	b := e.add("crowdsec", "1", nil)
	b.files["/etc/f"] = &file{data: []byte("old")}
	b.run = func(p *proc) int {
		if strings.HasPrefix(strings.Join(p.Cmd, " "), command) && times > 0 {
			times--
			return 1
		}
		return e.coreutils(p)
	}
	return e, b
}

// The move fails: for example a file that is itself a mount can't be replaced.
func TestWriteFileMoveFails(t *testing.T) {
	e, b := failing(t, "mv", 1)
	err := serve(t, e).WriteFile(t.Context(), "crowdsec", "/etc/f", []byte("new"), 0o600, nil)
	if _, ok := errors.AsType[*host.ExitError](err); !ok {
		t.Fatalf("got %v", err)
	}
	b.only(t, map[string]string{"/etc/f": "old"})
}

func TestWriteFileCleansUpAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, b := failing(t, "rm -f", 2)
		inner := b.run
		b.run = func(p *proc) int {
			if p.Cmd[0] == "mv" {
				return 1
			}
			return inner(p)
		}
		if err := inMemory(t, e).WriteFile(t.Context(), "crowdsec", "/etc/f", []byte("new"), 0o600, nil); err == nil {
			t.Error("no error")
		}
		b.only(t, map[string]string{"/etc/f": "old"})
	})
}

func TestWriteFileNotDurable(t *testing.T) {
	e, b := failing(t, "sync", 1)
	err := serve(t, e).WriteFile(t.Context(), "crowdsec", "/etc/f", []byte("new"), 0o600, nil)
	if !errors.Is(err, host.ErrNotDurable) {
		t.Errorf("got %v", err)
	}
	b.only(t, map[string]string{"/etc/f": "new"})
}

// The text must be on the disk before it takes the old one's place, and then the new name too. Root
// may not be able to open somebody else's file, when it has lost its special rights.
func TestWriteFileSyncs(t *testing.T) {
	e := newEngine(t)
	b := e.add("crowdsec", "1", nil)
	b.files["/etc/f"] = &file{data: []byte("old"), uid: 1000, gid: 1000}
	var order []string
	b.run = func(p *proc) int {
		if last := p.Cmd[len(p.Cmd)-1]; p.Cmd[0] == "sync" && last != "/etc" {
			order = append(order, "sync file as "+p.User)
		} else if p.Cmd[0] == "sync" || p.Cmd[0] == "mv" {
			order = append(order, p.Cmd[0]+" "+last)
		}
		return e.coreutils(p)
	}
	if err := serve(t, e).WriteFile(t.Context(), "crowdsec", "/etc/f", []byte("new"), 0o600, nil); err != nil {
		t.Fatal(err)
	}
	if want := []string{"sync file as 1000:1000", "mv /etc/f", "sync /etc"}; !slices.Equal(order, want) {
		t.Errorf("got %q, want %q", order, want)
	}
}

// The owner may be unable to get into a folder of root. Then root brings the text to the disk.
func TestWriteFileRootSyncs(t *testing.T) {
	e := newEngine(t)
	b := e.add("crowdsec", "1", nil)
	b.files["/etc/f"] = &file{data: []byte("old"), uid: 1000, gid: 1000}
	b.run = func(p *proc) int {
		if p.Cmd[0] == "sync" && p.User != "0" {
			return 1
		}
		return e.coreutils(p)
	}
	if err := serve(t, e).WriteFile(t.Context(), "crowdsec", "/etc/f", []byte("new"), 0o600, nil); err != nil {
		t.Error(err)
	}
}

// A command that hangs must not make the cleanup last longer than its own limit.
func TestWriteFileCleanUpHangs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEngine(t)
		b := e.add("crowdsec", "1", nil)
		tries := 0
		b.run = func(p *proc) int {
			switch p.Cmd[0] {
			case "mv":
				return 1
			case "rm": // refused at first, and then it hangs
				if tries++; tries > 1 {
					_, _ = io.Copy(io.Discard, p.in)
				}
				return 1
			}
			return e.coreutils(p)
		}
		start := time.Now()
		if err := inMemory(t, e).WriteFile(t.Context(), "crowdsec", "/etc/f", []byte("new"), 0o600, nil); err == nil {
			t.Error("no error")
		}
		if d := time.Since(start); d > 5100*time.Millisecond {
			t.Errorf("returned after %v", d)
		}
	})
}

// mkdir did its work but never ends, so a folder is what has to be cleaned up.
func TestWriteFileMkdirHangs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEngine(t)
		b := e.add("crowdsec", "1", nil)
		b.run = func(p *proc) int {
			code := e.coreutils(p)
			if p.Cmd[0] == "mkdir" {
				_, _ = io.Copy(io.Discard, p.in)
			}
			return code
		}
		if err := inMemory(t, e).WriteFile(t.Context(), "crowdsec", "/etc/f", []byte("new"), 0o600, nil); err == nil {
			t.Error("no error")
		}
		if len(b.files) != 2 {
			t.Errorf("left behind: %v", b.files)
		}
	})
}

// Cancelled while Docker unpacks: the old file stays and the new one is cleaned up.
func TestWriteFileCancelled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEngine(t)
		b := e.add("crowdsec", "1", nil)
		b.files["/etc/f"] = &file{data: []byte("old")}
		ctx, cancel := context.WithCancel(t.Context())
		c := inMemory(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPut { // Docker has it all, and finishes what it began
				body, _ := io.ReadAll(r.Body)
				r.Body = io.NopCloser(bytes.NewReader(body))
				cancel()
				<-time.After(time.Second)
			}
			e.ServeHTTP(w, r)
		}))
		if err := c.WriteFile(ctx, "crowdsec", "/etc/f", []byte("new"), 0o600, nil); !errors.Is(err, context.Canceled) {
			t.Errorf("got %v", err)
		}
		<-time.After(time.Minute) // also later nothing may turn up
		b.only(t, map[string]string{"/etc/f": "old"})
	})
}

// Docker can't stop a command, so one that began before the cancel must not act after our cleanup.
func TestWriteFileCancelledInCommand(t *testing.T) {
	for owner, commands := range map[int]map[string]string{
		0:    {"mkdir": "old", "rmdir": "old", "mv": "new"},
		1000: {"touch": "old", "chmod": "old", "chgrp": "old", "tee": "old", "mv": "new"},
	} {
		for command, want := range commands {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				e := newEngine(t)
				b := e.add("crowdsec", "1", nil)
				b.files["/data"] = &file{dir: true, mode: 0o755, uid: owner, gid: owner}
				b.files["/data/f"] = &file{data: []byte("old"), uid: owner, gid: owner}
				met := false
				b.run = func(p *proc) int {
					if p.Cmd[0] == command {
						met = true
						cancel()
						<-time.After(time.Second)
					}
					return e.coreutils(p)
				}
				err := inMemory(t, e).WriteFile(ctx, "crowdsec", "/data/f", []byte("new"), 0o600, nil)
				if !met || want == "new" && err != nil || want == "old" && !errors.Is(err, context.Canceled) {
					t.Errorf("cancelled in %s: %v", command, err)
				}
				<-time.After(time.Minute)
				b.only(t, map[string]string{"/data/f": want})
			})
		}
	}
}

// The text must arrive whole, also when tee itself sees nothing wrong.
func TestWriteFileOwnerGetsHalf(t *testing.T) {
	e := newEngine(t)
	b := e.add("crowdsec", "1", nil)
	b.files["/data"] = &file{dir: true, mode: 0o755, uid: 1000, gid: 1000}
	b.files["/data/f"] = &file{data: []byte("old"), uid: 1000, gid: 1000}
	b.run = func(p *proc) int {
		if p.Cmd[0] == "tee" {
			p.out(1, "ne")
			return 0
		}
		return e.coreutils(p)
	}
	if err := serve(t, e).WriteFile(t.Context(), "crowdsec", "/data/f", []byte("new"), 0o600, nil); err == nil {
		t.Error("no error")
	}
	b.only(t, map[string]string{"/data/f": "old"})
}

// Docker hangs: a cancelled write still returns.
func TestWriteFileHangs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEngine(t)
		e.add("crowdsec", "1", nil)
		ctx, cancel := context.WithCancel(t.Context())
		c := inMemory(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPut {
				_, _ = io.Copy(io.Discard, r.Body)
				cancel()
				<-r.Context().Done()
				return
			}
			e.ServeHTTP(w, r)
		}))
		start := time.Now()
		if err := c.WriteFile(ctx, "crowdsec", "/etc/f", []byte("new"), 0o600, nil); !errors.Is(err, context.Canceled) {
			t.Errorf("got %v", err)
		}
		if d := time.Since(start); d > 15*time.Second {
			t.Errorf("returned after %v", d)
		}
	})
}

// A container whose commands never end must not hold up the others, nor us for ever.
func TestWriteFileHostileContainer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEngine(t)
		e.add("bad", "1", func(p *proc) int { _, _ = io.Copy(io.Discard, p.in); return 0 })
		good := e.add("good", "2", nil)
		c := inMemory(t, e)
		start := time.Now()
		bad := make(chan error)
		go func() { bad <- c.WriteFile(t.Context(), "bad", "/etc/f", []byte("new"), 0o600, nil) }()
		synctest.Wait()
		ctx, cancel := context.WithTimeout(t.Context(), time.Hour)
		defer cancel()
		if err := c.WriteFile(ctx, "good", "/etc/f", []byte("new"), 0o600, nil); err != nil {
			t.Error(err)
		}
		if d := time.Since(start); d > time.Second {
			t.Errorf("the good container waited %v", d)
		}
		good.only(t, map[string]string{"/etc/f": "new"})
		select {
		case err := <-bad:
			if err == nil || errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("our own limit gave %v", err)
			}
		case <-time.After(time.Minute):
			t.Error("the bad container still holds us")
		}
	})
}

func TestWriteFileAtTheSameTime(t *testing.T) {
	e := newEngine(t)
	b := e.add("crowdsec", "1", nil)
	c := serve(t, e)
	done := make(chan error)
	texts := []string{strings.Repeat("a", 100_000), strings.Repeat("b", 100_000)}
	for _, text := range texts {
		go func() { done <- c.WriteFile(t.Context(), "crowdsec", "/etc/f", []byte(text), 0o600, nil) }()
	}
	for range texts {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	if len(b.files) != 3 || string(b.files["/etc/f"].data) != texts[0] && string(b.files["/etc/f"].data) != texts[1] {
		t.Error("the two texts are mixed, or something is left behind")
	}
}
