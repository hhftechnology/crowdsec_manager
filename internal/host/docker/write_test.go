package docker

import (
	"errors"
	"slices"
	"strings"
	"testing"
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
		if err := c.WriteFile(t.Context(), "crowdsec", p, []byte("fresh"), 0o640, nil); err != nil {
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

func uploads(e *engine) bool {
	return slices.ContainsFunc(e.seen(), func(r string) bool { return strings.HasPrefix(r, "PUT") })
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
		"root's folder, open to a group":  {map[string]*file{"/data": {dir: true, gid: 2000, mode: 0o775}}, 1000, ""},
		"root's, open to the user's own":  {map[string]*file{"/data": {dir: true, gid: 1000, mode: 0o775}}, 1000, "1000:1000"},
		"root's, open to root's group":    {map[string]*file{"/data": own(0, 0o775)}, 1001, "1001:0"},
		"open to root's group":            {map[string]*file{"/data": {dir: true, uid: 1001, mode: 0o775}}, 1001, "1001:0"},
		"root's folder, open to everyone": {map[string]*file{"/data": own(0, 0o757)}, 1000, ""},
		"a folder higher up is a user's":  {map[string]*file{"/": own(1000, 0o755), "/data": own(1000, 0o755)}, 1000, "1000:1000"},
		"higher up is a third user's":     {map[string]*file{"/": own(2000, 0o755), "/data": own(1000, 0o755)}, 1000, ""},
		"shared with another group":       {map[string]*file{"/data": {dir: true, uid: 1000, gid: 2000, mode: 0o775}}, 1000, ""},
		"open to the user's own group":    {map[string]*file{"/data": own(1000, 0o775)}, 1000, "1000:1000"},
		"open to everyone":                {map[string]*file{"/data": own(1000, 0o777)}, 1000, ""},
		"below a folder like /tmp":        {map[string]*file{"/": own(0, 0o1777), "/data": own(1000, 0o755)}, 1000, "1000:1000"},
		"in a folder like /tmp":           {map[string]*file{"/data": own(0, 0o1777)}, 1000, ""},
		"root's in a shared folder":       {map[string]*file{"/data": {dir: true, uid: 1000, gid: 2000, mode: 0o775}}, 0, "0"},
	} {
		e := newEngine(t)
		b := e.add("crowdsec", "1", nil)
		for p, f := range c.folders {
			b.files[p] = f
		}
		group := c.owner
		if strings.Contains(c.user, ":") {
			group = number(c.user, 1)
		}
		b.files["/data/f"] = &file{data: []byte("old"), uid: c.owner, gid: group}
		start := time.Now()
		err := serve(t, e).WriteFile(t.Context(), "crowdsec", "/data/f", []byte("new"), 0o640, nil)
		if c.user == "" {
			if d := time.Since(start); d > 2*time.Second {
				t.Errorf("%s: refused only after %v, though there was nothing to clean up", name, d)
			}
			if !errors.Is(err, host.ErrNotAllowed) || !strings.Contains(err.Error(), "take that right away") || usersOf(e) != nil {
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
		if f := b.files["/data/f"]; f.uid != c.owner || f.gid != group {
			t.Errorf("%s: owner is now %d:%d", name, f.uid, f.gid)
		}
		if f := b.files["/data/f"]; f.mode != 0o640 {
			t.Errorf("%s: mode %o", name, f.mode)
		}
		// Docker unpacks an upload as root, wherever the folder leads by then.
		if sent := uploads(e); sent != (c.user == "0") {
			t.Errorf("%s: uploaded through Docker: %v", name, sent)
		}
	}
}

// Root without its special rights can't look into private folders, but their owner can. That user may
// fake the answer, so it must never make root do the work.
func TestWriteFileOwnerLooks(t *testing.T) {
	for name, c := range map[string]struct {
		owner string // what stat says as the owner; empty: the truth
		code  int
		want  string
	}{
		"truth":   {"", 0, "new"},
		"fake":    {"0 0 41ed\n0 0 41ed\n", 0, "new"},
		"refused": {"no", 1, "old"},
	} {
		e := newEngine(t)
		b := e.add("crowdsec", "1", nil)
		b.files["/data"] = &file{dir: true, uid: 1000, gid: 1000, mode: 0o700}
		b.files["/data/f"] = &file{data: []byte("old"), uid: 1000, gid: 1000}
		var looked []string
		b.run = func(p *proc) int {
			if p.Cmd[0] != "stat" {
				return e.coreutils(p)
			}
			looked = append(looked, p.User)
			if p.User == "0" {
				p.out(1, "0 0 41ed\n") // it gets as far as the first folder
				return 1
			}
			if c.owner == "" {
				return e.coreutils(p)
			}
			p.out(1, c.owner)
			return c.code
		}
		err := serve(t, e).WriteFile(t.Context(), "crowdsec", "/data/f", []byte("new"), 0o600, nil)
		if (err == nil) != (c.want == "new") || !slices.Equal(looked, []string{"0", "1000:1000"}) {
			t.Errorf("%s: %v, looked as %q", name, err, looked)
		}
		if slices.Contains(usersOf(e), "0") || uploads(e) {
			t.Errorf("%s: root did the work", name)
		}
		b.only(t, map[string]string{"/data/f": c.want})
	}
}

// ownedLinks gives user 1000 a folder with links into folders of root.
func ownedLinks(b *box) {
	for _, dir := range []string{"/srv", "/etc/cs"} {
		b.files[dir] = &file{dir: true, mode: 0o755}
	}
	b.files["/data"] = &file{dir: true, mode: 0o755, uid: 1000, gid: 1000}
	b.files["/etc/cs/shadow"] = &file{data: []byte("old")}
	b.files["/etc/own"] = &file{data: []byte("old"), uid: 1000, gid: 1000}
	b.files["/data/evil"] = &file{link: "/etc/cs/shadow", uid: 1000}
	b.files["/data/new"] = &file{link: "/etc/cs/cron", uid: 1000}
	b.files["/data/fine"] = &file{link: "/etc/own", uid: 1000}
	b.files["/data/conf"] = &file{link: "../etc/cs", uid: 1000}
	b.files["/srv/hop"] = &file{link: "../data/evil"} // root's, but it leads through theirs
}

// Who owns a link decides where it leads, so it must not choose somebody else's file for us.
func TestWriteFileThroughOwnedLink(t *testing.T) {
	e := newEngine(t)
	b := e.add("crowdsec", "1", nil)
	ownedLinks(b)
	c := serve(t, e)
	for _, p := range []string{"/data/evil", "/data/new", "/srv/hop", "/data/conf/shadow", "/data/conf/another"} {
		if err := c.WriteFile(t.Context(), "crowdsec", p, []byte("x"), 0o600, nil); !errors.Is(err, host.ErrNotAllowed) {
			t.Errorf("%s: %v", p, err)
		}
	}
	if err := c.WriteFile(t.Context(), "crowdsec", "/data/fine", []byte("new"), 0o600, nil); err != nil {
		t.Error(err)
	}
	b.only(t, map[string]string{"/etc/cs/shadow": "old", "/etc/own": "new"})
}

// Anybody can read our command line, and put a link where we are about to make a file.
func TestWriteFilePlantedLink(t *testing.T) {
	e := newEngine(t)
	b := e.add("crowdsec", "1", nil)
	planted := false
	b.run = func(p *proc) int {
		if p.User == "0" && p.Cmd[0] != "stat" && !planted {
			planted = true
			e.mu.Lock()
			b.files[p.Cmd[len(p.Cmd)-1]] = &file{link: "/etc/planted", uid: 1000}
			e.mu.Unlock()
		}
		return e.coreutils(p)
	}
	if err := serve(t, e).WriteFile(t.Context(), "crowdsec", "/etc/f", []byte("new"), 0o600, nil); err == nil {
		t.Error("no error")
	}
	b.only(t, nil)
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
		err := c.WriteFile(t.Context(), "crowdsec", p, []byte("x"), 0o600, nil)
		if err == nil || want != nil && !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", p, err, want)
		}
	}
	if err := c.WriteFile(t.Context(), "crowdsec", "/etc/big", make([]byte, 4<<20+1), 0o600, nil); !errors.Is(err, host.ErrTooLarge) {
		t.Errorf("more than 4 MB: %v", err)
	}
	b.only(t, nil)
	if b.buried != nil {
		t.Errorf("text went where nobody finds it: %q", b.buried)
	}
	b.stopped = true
	if err := c.WriteFile(t.Context(), "crowdsec", "/etc/f", []byte("x"), 0o600, nil); err == nil || !strings.Contains(err.Error(), "not run") {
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
		err := c.WriteFile(t.Context(), "crowdsec", p, []byte("new"), 0o600, nil)
		if !errors.Is(err, host.ErrNotAllowed) || !strings.Contains(err.Error(), "/etc/single is mounted as a single file") || !strings.Contains(err.Error(), "mount its folder") {
			t.Errorf("%s: %v", p, err)
		}
	}
	if users := usersOf(e); users != nil || uploads(e) {
		t.Errorf("something was tried, as %q", users)
	}
	if err := c.WriteFile(t.Context(), "crowdsec", "/etc/other", []byte("new"), 0o600, nil); err != nil {
		t.Errorf("a file in a mounted folder: %v", err)
	}
	b.only(t, map[string]string{"/etc/single": "old", "/etc/other": "new"})
}

// Without the right to change the folder, no text may be sent: it could not be removed again.
func TestWriteFileChecksFolderFirst(t *testing.T) {
	for _, broken := range []string{"mkdir", "rmdir"} {
		e := newEngine(t)
		b := e.add("crowdsec", "1", nil)
		b.run = func(p *proc) int {
			if p.Cmd[0] == broken && broken != "" {
				if broken == "rmdir" {
					broken = "" // the cleanup may then succeed
				}
				return 1
			}
			return e.coreutils(p)
		}
		if err := serve(t, e).WriteFile(t.Context(), "crowdsec", "/etc/f", []byte("new"), 0o600, nil); err == nil {
			t.Errorf("%s fails: no error", broken)
		}
		if uploads(e) {
			t.Errorf("%s fails: the text was sent", broken)
		}
		b.only(t, nil)
	}
}
