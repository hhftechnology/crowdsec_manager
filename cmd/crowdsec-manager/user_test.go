//go:build linux

package main

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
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

func writeTask(t *testing.T, proc, id, uid, gid, groups string) {
	t.Helper()
	dir := filepath.Join(proc, id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	status := "Name:\tcrowdsec-manager\nUid:\t" + uid + "\nGid:\t" + gid + "\nGroups:\t" + groups + "\n"
	if err := os.WriteFile(filepath.Join(dir, "status"), []byte(status), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestEveryThreadMustHaveChanged(t *testing.T) {
	want := identity{1000, 100}
	proc := t.TempDir()
	writeTask(t, proc, "1", "1000\t1000\t1000\t1000", "100\t100\t100\t100", "100 988")
	writeTask(t, proc, "2", "1000\t1000\t1000\t1000", "100\t100\t100\t100", "100 988")
	if err := threadsAre(proc, want); err != nil {
		t.Fatalf("all changed: %v", err)
	}
	writeTask(t, proc, "3", "1000\t0\t1000\t1000", "100\t100\t100\t100", "100")
	if err := threadsAre(proc, want); err == nil || !strings.Contains(err.Error(), "3") {
		t.Fatalf("a thread that is still root: %v", err)
	}
}

func TestAThreadInTheRootGroupCounts(t *testing.T) {
	proc := t.TempDir()
	writeTask(t, proc, "7", "1000\t1000\t1000\t1000", "100\t100\t100\t100", "0 100")
	if err := threadsAre(proc, identity{1000, 100}); err == nil {
		t.Fatal("a thread in group 0 passed")
	}
}

func TestAThreadStillInGroupRootCounts(t *testing.T) {
	proc := t.TempDir()
	writeTask(t, proc, "8", "1000\t1000\t1000\t1000", "100\t100\t0\t100", "100")
	if err := threadsAre(proc, identity{1000, 100}); err == nil || !strings.Contains(err.Error(), "8") {
		t.Fatalf("a thread with saved group 0: %v", err)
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
