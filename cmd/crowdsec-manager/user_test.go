//go:build linux

package main

import (
	"bytes"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/hhftechnology/crowdsec-manager/internal/platform"
	"github.com/hhftechnology/crowdsec-manager/internal/store"
)

func TestWantedUser(t *testing.T) {
	tests := []struct {
		name    string
		environ []string
		want    identity
		set     bool
		wrong   string // part of the error, "" for none
	}{
		{"neither", nil, identity{}, false, ""},
		{"both", []string{"PUID=1000", "PGID=100"}, identity{1000, 100}, true, ""},
		{"empty counts as not set", []string{"PUID=", "PGID="}, identity{}, false, ""},
		{"only PUID", []string{"PUID=1000"}, identity{}, false, "set both PUID and PGID"},
		{"only PGID", []string{"PGID=100"}, identity{}, false, "set both PUID and PGID"},
		{"not a number", []string{"PUID=me", "PGID=100"}, identity{}, false, `PUID: "me"`},
		{"negative", []string{"PUID=1000", "PGID=-1"}, identity{}, false, `PGID: "-1"`},
		{"too large", []string{"PUID=4294967296", "PGID=100"}, identity{}, false, "PUID"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, set, err := wantedUser(tt.environ)
			if tt.wrong != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wrong) {
					t.Fatalf("error %v, want one with %q", err, tt.wrong)
				}
				return
			}
			if err != nil || got != tt.want || set != tt.set {
				t.Fatalf("got %v, %v, %v; want %v, %v", got, set, err, tt.want, tt.set)
			}
		})
	}
}

const noCaps = "0000000000000000"

func me() identity { return identity{os.Getuid(), os.Getgid()} }

func owner(t *testing.T, path string) identity {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	st := info.Sys().(*syscall.Stat_t)
	return identity{int(st.Uid), int(st.Gid)}
}

func TestMissingDataFolderIsMadeForThem(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	if err := prepareDataDir(dir, me()); err != nil {
		t.Fatal(err)
	}
	if got := owner(t, dir); got != me() {
		t.Fatalf("owner %v, want %v", got, me())
	}
	if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("mode %v, %v; want 0700: only the manager may read it", info.Mode().Perm(), err)
	}
}

func TestTheirOwnDataFolderIsKept(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "manager.db"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := prepareDataDir(dir, me()); err != nil {
		t.Fatal(err)
	}
}

func TestDataFolderOfSomeoneElseStopsTheStart(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "manager.db"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	other := identity{me().uid + 1, me().gid + 1}
	err := prepareDataDir(dir, other)
	if err == nil {
		t.Fatal("no error")
	}
	for _, part := range []string{dir, me().String(), other.String()} {
		if !strings.Contains(err.Error(), part) {
			t.Errorf("error %q does not name %q", err, part)
		}
	}
}

func TestADataFolderThatIsAFileStopsTheStart(t *testing.T) {
	file := filepath.Join(t.TempDir(), "data")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := prepareDataDir(file, me()); err == nil || !strings.Contains(err.Error(), "not a folder") {
		t.Fatalf("error %v", err)
	}
}

func writeTask(t *testing.T, proc, id, uid, gid, groups, caps string) {
	t.Helper()
	dir := filepath.Join(proc, id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	status := "Name:\tcrowdsec-manager\nUid:\t" + uid + "\nGid:\t" + gid + "\nGroups:\t" + groups +
		"\nCapInh:\t0000000000000000\nCapPrm:\t" + caps + "\nCapEff:\t" + caps + "\nCapAmb:\t0000000000000000\n"
	if err := os.WriteFile(filepath.Join(dir, "status"), []byte(status), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestEveryThreadMustHaveChanged(t *testing.T) {
	want := identity{1000, 100}
	proc := t.TempDir()
	writeTask(t, proc, "1", "1000\t1000\t1000\t1000", "100\t100\t100\t100", "100 988", noCaps)
	writeTask(t, proc, "2", "1000\t1000\t1000\t1000", "100\t100\t100\t100", "100 988", noCaps)
	if err := threadsAre(proc, want); err != nil {
		t.Fatalf("all changed: %v", err)
	}
	writeTask(t, proc, "3", "1000\t0\t1000\t1000", "100\t100\t100\t100", "100", noCaps)
	if err := threadsAre(proc, want); err == nil || !strings.Contains(err.Error(), "3") {
		t.Fatalf("a thread that is still root: %v", err)
	}
}

func TestAThreadInTheRootGroupCounts(t *testing.T) {
	proc := t.TempDir()
	writeTask(t, proc, "7", "1000\t1000\t1000\t1000", "100\t100\t100\t100", "0 100", noCaps)
	if err := threadsAre(proc, identity{1000, 100}); err == nil {
		t.Fatal("a thread in group 0 passed")
	}
}

func TestAThreadStillInGroupRootCounts(t *testing.T) {
	proc := t.TempDir()
	writeTask(t, proc, "8", "1000\t1000\t1000\t1000", "100\t100\t0\t100", "100", noCaps)
	if err := threadsAre(proc, identity{1000, 100}); err == nil || !strings.Contains(err.Error(), "8") {
		t.Fatalf("a thread with saved group 0: %v", err)
	}
}

func TestAThreadWithCapabilitiesCounts(t *testing.T) {
	proc := t.TempDir()
	writeTask(t, proc, "9", "1000\t1000\t1000\t1000", "100\t100\t100\t100", "100", "000001ffffffffff")
	if err := threadsAre(proc, identity{1000, 100}); err == nil {
		t.Fatal("a thread with capabilities passed")
	}
}

func TestAThreadWithAmbientCapabilitiesCounts(t *testing.T) {
	status := "Uid:\t1000\t1000\t1000\t1000\nGid:\t100\t100\t100\t100\nGroups:\t100\n" +
		"CapPrm:\t" + noCaps + "\nCapEff:\t" + noCaps + "\nCapAmb:\t0000000000000400\n"
	if threadIs(status, identity{1000, 100}) {
		t.Fatal("a thread with an ambient capability passed")
	}
}

func TestAStatusWithoutItsLinesCounts(t *testing.T) {
	if threadIs("Name:\tcrowdsec-manager\n", identity{1000, 100}) {
		t.Fatal("a status without Uid, Gid and capabilities passed")
	}
}

func TestNoThreadsToReadIsAnError(t *testing.T) {
	if err := threadsAre(t.TempDir(), identity{1000, 100}); err == nil {
		t.Fatal("no error")
	}
}

func TestSocketGroup(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "docker.sock")
	l, err := listenUnix(sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	gid, ok := socketGroup("unix://" + sock)
	if !ok || gid != me().gid {
		t.Fatalf("got %d, %v; want %d", gid, ok, me().gid)
	}
	if _, ok := socketGroup("unix://" + filepath.Join(dir, "missing.sock")); ok {
		t.Fatal("a missing socket has a group")
	}
	if _, ok := socketGroup("tcp://docker-proxy:2375"); ok {
		t.Fatal("a tcp address has a group")
	}
}

func listenUnix(path string) (net.Listener, error) { return net.Listen("unix", path) }

func TestPlanUser(t *testing.T) {
	root, user := identity{0, 0}, identity{1000, 100}
	both := []string{"PUID=1000", "PGID=100"}
	tests := []struct {
		name    string
		environ []string
		current identity
		want    identity
		needed  bool
		wrong   string
	}{
		{"not set, as root", nil, root, identity{}, false, ""},
		{"not set, as a user", nil, user, identity{}, false, ""},
		{"set, as root", both, root, user, true, ""},
		{"set, already that user", both, user, user, false, ""},
		{"set, as another user", both, identity{1001, 100}, identity{}, false, "can't change to them"},
		{"PUID 0", []string{"PUID=0", "PGID=100"}, root, identity{}, false, "can't be 0"},
		{"PGID 0", []string{"PUID=1000", "PGID=0"}, root, identity{}, false, "can't be 0"},
		{"both 0, as root", []string{"PUID=0", "PGID=0"}, root, identity{}, false, "can't be 0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, needed, err := planUser(tt.environ, tt.current)
			if tt.wrong != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wrong) {
					t.Fatalf("error %v, want one with %q", err, tt.wrong)
				}
				return
			}
			if err != nil || got != tt.want || needed != tt.needed {
				t.Fatalf("got %v, %v, %v; want %v, %v", got, needed, err, tt.want, tt.needed)
			}
		})
	}
}

// switchCall is what becomeUserWith asked the switch to do.
type switchCall struct {
	want   identity
	groups []int
	calls  int
}

func (s *switchCall) change(want identity, groups []int) error {
	s.want, s.groups = want, groups
	s.calls++
	return nil
}

func becomeIn(t *testing.T, cfg platform.Config, environ []string, current identity) (*switchCall, string, error) {
	t.Helper()
	var log bytes.Buffer
	sw := &switchCall{}
	err := becomeUserWith(cfg, environ, slog.New(slog.NewTextHandler(&log, nil)), current, sw.change)
	return sw, log.String(), err
}

func TestBecomeUserSaysOnceThatItRunsAsRoot(t *testing.T) {
	sw, log, err := becomeIn(t, platform.Config{DataDir: t.TempDir()}, nil, identity{0, 0})
	if err != nil || sw.calls != 0 || !strings.Contains(log, "set PUID and PGID") {
		t.Fatalf("err %v, %d switches, log %q", err, sw.calls, log)
	}
	sw, log, err = becomeIn(t, platform.Config{DataDir: t.TempDir()}, nil, me())
	if me().uid != 0 && (err != nil || sw.calls != 0 || log != "") {
		t.Fatalf("as a user: err %v, %d switches, log %q", err, sw.calls, log)
	}
}

func TestBecomeUserAddsTheSocketsGroup(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "docker.sock")
	l, err := listenUnix(sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	socketGID := me().gid
	if socketGID == 0 {
		socketGID = 988
		if err := os.Chown(sock, 0, socketGID); err != nil {
			t.Fatal(err)
		}
	}
	want := identity{me().uid, socketGID + 1}
	if want.uid == 0 {
		want.uid = 1000
	}
	cfg := platform.Config{DataDir: filepath.Join(t.TempDir(), "data"), Docker: "unix://" + sock}
	sw, _, err := becomeIn(t, cfg, []string{"PUID=" + strconv.Itoa(want.uid), "PGID=" + strconv.Itoa(want.gid)}, identity{0, 0})
	if err != nil || sw.calls != 1 || sw.want != want || !slices.Equal(sw.groups, []int{want.gid, socketGID}) {
		t.Fatalf("err %v, switch %+v, want %v with groups %d and %d", err, sw, want, want.gid, socketGID)
	}
}

func TestBecomeUserLeavesGroupRootOut(t *testing.T) {
	if me().uid != 0 {
		t.Log("only root can give a socket to group 0; CI runs this as a user")
		return
	}
	dir := t.TempDir()
	sock := filepath.Join(dir, "docker.sock")
	l, err := listenUnix(sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	if err := os.Chown(sock, 0, 0); err != nil {
		t.Fatal(err)
	}
	cfg := platform.Config{DataDir: filepath.Join(dir, "data"), Docker: "unix://" + sock}
	sw, log, err := becomeIn(t, cfg, []string{"PUID=1000", "PGID=100"}, identity{0, 0})
	if err != nil || !slices.Equal(sw.groups, []int{100}) || !strings.Contains(log, "belongs to group root") {
		t.Fatalf("err %v, groups %v, log %q", err, sw.groups, log)
	}
}

func TestBecomeUserNamesV2DataFirst(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "settings.db"), []byte("v2"), 0o600); err != nil {
		t.Fatal(err)
	}
	other := identity{me().uid + 1, me().gid + 1}
	sw, _, err := becomeIn(t, platform.Config{DataDir: dir}, []string{"PUID=" + strconv.Itoa(other.uid), "PGID=" + strconv.Itoa(other.gid)}, identity{0, 0})
	if !errors.Is(err, store.ErrV2Data) || sw.calls != 0 {
		t.Fatalf("err %v, %d switches; want ErrV2Data", err, sw.calls)
	}
}

func TestBecomeUserStopsBeforeTheSwitchWhenTheFolderIsWrong(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "manager.db"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	other := identity{me().uid + 1, me().gid + 1}
	sw, _, err := becomeIn(t, platform.Config{DataDir: dir}, []string{"PUID=" + strconv.Itoa(other.uid), "PGID=" + strconv.Itoa(other.gid)}, identity{0, 0})
	if err == nil || sw.calls != 0 {
		t.Fatalf("err %v, %d switches", err, sw.calls)
	}
}

func TestADataFolderThatIsALinkStopsTheStart(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "real")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "data")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := prepareDataDir(link, me()); err == nil || !strings.Contains(err.Error(), "link") {
		t.Fatalf("error %v", err)
	}
}

func TestMissingParentsStayPassable(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "srv", "csm", "data")
	if err := prepareDataDir(dir, me()); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Dir(dir))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("parent is %v, want 0755", info.Mode().Perm())
	}
}

func TestBecomeUserSaysADataFileIsNotAFolder(t *testing.T) {
	file := filepath.Join(t.TempDir(), "data")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err := becomeIn(t, platform.Config{DataDir: file}, []string{"PUID=1000", "PGID=100"}, identity{0, 0})
	if err == nil || !strings.Contains(err.Error(), "not a folder") {
		t.Fatalf("error %v", err)
	}
}
