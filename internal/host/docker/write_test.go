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

// only fails when the container holds other files than these; /etc is always there.
func (b *box) only(t *testing.T, want map[string]string) {
	t.Helper()
	for p, f := range b.files {
		if f.dir || f.link != "" {
			continue
		}
		if text, ok := want[p]; !ok || text != string(f.data) {
			t.Errorf("unexpected file %s: %.40q", p, f.data)
		}
	}
	for p := range want {
		if b.files[p] == nil {
			t.Errorf("%s is missing", p)
		}
	}
}

func TestWriteFile(t *testing.T) {
	e := newEngine(t)
	b := e.add("crowdsec", "1", nil)
	b.files["/etc/old"] = &file{data: []byte("old"), mode: 0o644, uid: 1000, gid: 1001}
	b.files["/etc/link"] = &file{link: "/etc/old"}
	b.files["/etc/new.csm-new"] = &file{data: []byte("somebody else's")}
	c := serve(t, e)
	for _, p := range []string{"/etc/link", "/etc/new"} {
		if err := c.WriteFile(t.Context(), "crowdsec", p, []byte("fresh"), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	b.only(t, map[string]string{"/etc/old": "fresh", "/etc/new": "fresh", "/etc/new.csm-new": "somebody else's"})
	if f := b.files["/etc/old"]; f.uid != 1000 || f.gid != 1001 || f.mode != 0o640 {
		t.Errorf("old file: owner %d:%d, mode %o", f.uid, f.gid, f.mode)
	}
	if f := b.files["/etc/new"]; f.uid != 0 || f.gid != 0 || f.mode != 0o640 {
		t.Errorf("new file: owner %d:%d, mode %o", f.uid, f.gid, f.mode)
	}
	if b.files["/etc/link"].link == "" {
		t.Error("the link was replaced")
	}
}

// usersOf lists who ran each command that changes something.
func usersOf(e *engine) []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	var users []string
	for _, p := range e.execs {
		if p.Cmd[0] != "stat" && p.Cmd[0] != "sync" {
			users = append(users, p.User)
		}
	}
	slices.Sort(users)
	return slices.Compact(users)
}

// Root must not work in a folder that somebody else can swap for a link.
func TestWriteFileUser(t *testing.T) {
	own := func(uid int, mode int64) *file { return &file{dir: true, uid: uid, gid: uid, mode: mode} }
	for name, c := range map[string]struct {
		folders map[string]*file
		owner   int
		user    string // empty: refused
	}{
		"root's file in a user's folder":  {map[string]*file{"/data": own(1000, 0o755)}, 0, "0"},
		"user's file in root's folder":    {map[string]*file{"/data": own(0, 0o755)}, 1000, "0"},
		"user's file in the same folder":  {map[string]*file{"/data": own(1000, 0o755)}, 1000, "1000:1000"},
		"folder of a third user":          {map[string]*file{"/data": own(2000, 0o755)}, 1000, ""},
		"root's folder, open to a group":  {map[string]*file{"/data": own(0, 0o775)}, 1000, ""},
		"root's folder, open to everyone": {map[string]*file{"/data": own(0, 0o757)}, 1000, ""},
		"a folder higher up is a user's":  {map[string]*file{"/": own(1000, 0o755), "/data": own(0, 0o755)}, 1000, ""},
	} {
		e := newEngine(t)
		b := e.add("crowdsec", "1", nil)
		for p, f := range c.folders {
			b.files[p] = f
		}
		b.files["/data/f"] = &file{data: []byte("old"), uid: c.owner, gid: c.owner}
		err := serve(t, e).WriteFile(t.Context(), "crowdsec", "/data/f", []byte("new"), 0o600)
		if c.user == "" {
			if !errors.Is(err, host.ErrNotAllowed) || !strings.Contains(err.Error(), "same owner") || slices.Contains(usersOf(e), "0") {
				t.Errorf("%s: %v, as %q", name, err, usersOf(e))
			}
			b.only(t, map[string]string{"/data/f": "old"})
			continue
		}
		if got := usersOf(e); err != nil || !slices.Equal(got, []string{c.user}) {
			t.Errorf("%s: %v, as %q", name, err, got)
			continue
		}
		b.only(t, map[string]string{"/data/f": "new"})
		if f := b.files["/data/f"]; f.uid != c.owner || f.gid != c.owner {
			t.Errorf("%s: owner is now %d:%d", name, f.uid, f.gid)
		}
	}
}

// Who owns a link decides where it leads, so it must not choose somebody else's file for us.
func TestWriteFileThroughOwnedLink(t *testing.T) {
	e := newEngine(t)
	b := e.add("crowdsec", "1", nil)
	b.files["/etc/shadow"] = &file{data: []byte("old")}
	b.files["/etc/own"] = &file{data: []byte("old"), uid: 1000, gid: 1000}
	b.files["/data/evil"] = &file{link: "/etc/shadow", uid: 1000}
	b.files["/data/new"] = &file{link: "/etc/cron", uid: 1000}
	b.files["/data/fine"] = &file{link: "/etc/own", uid: 1000}
	c := serve(t, e)
	for _, p := range []string{"/data/evil", "/data/new"} {
		if err := c.WriteFile(t.Context(), "crowdsec", p, []byte("x"), 0o600); !errors.Is(err, host.ErrNotAllowed) {
			t.Errorf("%s: %v", p, err)
		}
	}
	if err := c.WriteFile(t.Context(), "crowdsec", "/data/fine", []byte("new"), 0o600); err != nil {
		t.Error(err)
	}
	b.only(t, map[string]string{"/etc/shadow": "old", "/etc/own": "new"})
}

func TestWriteFileRefused(t *testing.T) {
	e := newEngine(t)
	b := e.add("crowdsec", "1", nil)
	b.files["/etc/dirlink"] = &file{link: "/etc"}
	b.files["/run"] = &file{dir: true}
	b.tmpfs = "/run"
	c := serve(t, e)
	for p, want := range map[string]error{
		"/etc": nil, "/etc/dirlink": nil, "relative": nil,
		"/nowhere/file": host.ErrNotFound,
		"/etc/a/../f":   host.ErrNotAllowed,
		"/run/key":      host.ErrNotAllowed,
	} {
		err := c.WriteFile(t.Context(), "crowdsec", p, []byte("x"), 0o600)
		if err == nil || want != nil && !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", p, err, want)
		}
	}
	if err := c.WriteFile(t.Context(), "crowdsec", "/etc/big", make([]byte, 4<<20+1), 0o600); !errors.Is(err, host.ErrTooLarge) {
		t.Errorf("more than 4 MB: %v", err)
	}
	b.only(t, nil)
	if b.buried != nil {
		t.Errorf("text went where nobody finds it: %q", b.buried)
	}
	b.stopped = true
	if err := c.WriteFile(t.Context(), "crowdsec", "/etc/f", []byte("x"), 0o600); err == nil || !strings.Contains(err.Error(), "not run") {
		t.Errorf("stopped container: %v", err)
	}
}

// Linux does not let a move replace a mount, so nothing may be sent and the user must learn why.
func TestWriteFileMountedFile(t *testing.T) {
	e := newEngine(t)
	b := e.add("crowdsec", "1", nil)
	b.mounts = []Mount{{Type: "bind", Destination: "/etc/single"}, {Type: "bind", Destination: "/etc"}}
	b.files["/etc/single"] = &file{data: []byte("old"), uid: 1000, gid: 1000}
	b.files["/etc/link"] = &file{link: "/etc/single"}
	c := serve(t, e)
	for _, p := range []string{"/etc/single", "/etc//single", "/etc/link"} {
		err := c.WriteFile(t.Context(), "crowdsec", p, []byte("new"), 0o600)
		if !errors.Is(err, host.ErrNotAllowed) || !strings.Contains(err.Error(), "/etc/single is mounted as a single file") || !strings.Contains(err.Error(), "mount its folder") {
			t.Errorf("%s: %v", p, err)
		}
	}
	if users := usersOf(e); users != nil || slices.ContainsFunc(e.seen(), func(r string) bool { return strings.HasPrefix(r, "PUT") }) {
		t.Errorf("something was tried, as %q", users)
	}
	if err := c.WriteFile(t.Context(), "crowdsec", "/etc/other", []byte("new"), 0o600); err != nil {
		t.Errorf("a file in a mounted folder: %v", err)
	}
	b.only(t, map[string]string{"/etc/single": "old", "/etc/other": "new"})
}

// Without the right to change the folder, no text may be sent: it could not be removed again.
func TestWriteFileChecksFolderFirst(t *testing.T) {
	for _, broken := range []string{"touch", "rm"} {
		e := newEngine(t)
		b := e.add("crowdsec", "1", nil)
		b.run = func(p *proc) int {
			if p.Cmd[0] == broken && !slices.Contains(p.Cmd, "-f") {
				return 1
			}
			return e.coreutils(p)
		}
		if err := serve(t, e).WriteFile(t.Context(), "crowdsec", "/etc/f", []byte("new"), 0o600); err == nil {
			t.Errorf("%s fails: no error", broken)
		}
		if slices.ContainsFunc(e.seen(), func(r string) bool { return strings.HasPrefix(r, "PUT") }) {
			t.Errorf("%s fails: the text was sent", broken)
		}
		b.only(t, nil)
	}
}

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
	err := serve(t, e).WriteFile(t.Context(), "crowdsec", "/etc/f", []byte("new"), 0o600)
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
		if err := inMemory(t, e).WriteFile(t.Context(), "crowdsec", "/etc/f", []byte("new"), 0o600); err == nil {
			t.Error("no error")
		}
		b.only(t, map[string]string{"/etc/f": "old"})
	})
}

func TestWriteFileNotDurable(t *testing.T) {
	e, b := failing(t, "sync", 1)
	err := serve(t, e).WriteFile(t.Context(), "crowdsec", "/etc/f", []byte("new"), 0o600)
	if !errors.Is(err, host.ErrNotDurable) {
		t.Errorf("got %v", err)
	}
	b.only(t, map[string]string{"/etc/f": "new"})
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
		if err := c.WriteFile(ctx, "crowdsec", "/etc/f", []byte("new"), 0o600); !errors.Is(err, context.Canceled) {
			t.Errorf("got %v", err)
		}
		<-time.After(time.Minute) // also later nothing may turn up
		b.only(t, map[string]string{"/etc/f": "old"})
	})
}

// Docker can't stop a command, so one that began before the cancel must not act after our cleanup.
func TestWriteFileCancelledInCommand(t *testing.T) {
	for command, want := range map[string]string{"touch": "old", "rm": "old", "mv": "new"} {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			e := newEngine(t)
			b := e.add("crowdsec", "1", nil)
			b.files["/etc/f"] = &file{data: []byte("old")}
			b.run = func(p *proc) int {
				if p.Cmd[0] == command {
					cancel()
					<-time.After(time.Second)
				}
				return e.coreutils(p)
			}
			err := inMemory(t, e).WriteFile(ctx, "crowdsec", "/etc/f", []byte("new"), 0o600)
			if want == "new" && err != nil || want == "old" && !errors.Is(err, context.Canceled) {
				t.Errorf("cancelled in %s: %v", command, err)
			}
			<-time.After(time.Minute)
			b.only(t, map[string]string{"/etc/f": want})
		})
	}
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
		if err := c.WriteFile(ctx, "crowdsec", "/etc/f", []byte("new"), 0o600); !errors.Is(err, context.Canceled) {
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
		go func() { bad <- c.WriteFile(t.Context(), "bad", "/etc/f", []byte("new"), 0o600) }()
		synctest.Wait()
		ctx, cancel := context.WithTimeout(t.Context(), time.Hour)
		defer cancel()
		if err := c.WriteFile(ctx, "good", "/etc/f", []byte("new"), 0o600); err != nil {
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
		go func() { done <- c.WriteFile(t.Context(), "crowdsec", "/etc/f", []byte(text), 0o600) }()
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
