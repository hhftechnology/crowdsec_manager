//go:build linux

package main

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/hhftechnology/crowdsec-manager/internal/platform"
	"github.com/hhftechnology/crowdsec-manager/internal/store"
)

// identity is a user and its group, by number.
type identity struct{ uid, gid int }

func (id identity) String() string { return fmt.Sprintf("%d:%d", id.uid, id.gid) }

// switcher changes the groups, the group and the user of every thread.
type switcher func(want identity, groups []int) error

// becomeUser runs before anything is opened. With PUID and PGID, a program started as root gives
// them a new data folder, takes the Docker socket's group, and then runs as them in every thread.
// Without them it stays as it was started, and says once how to change that when that is root.
func becomeUser(cfg platform.Config, environ []string, log *slog.Logger) error {
	return becomeUserWith(cfg, environ, log, identity{os.Geteuid(), os.Getegid()}, switchTo)
}

func becomeUserWith(cfg platform.Config, environ []string, log *slog.Logger, current identity, change switcher) error {
	want, needed, err := planUser(environ, current)
	if err != nil {
		return err
	}
	if !needed {
		if want == (identity{}) && current.uid == 0 {
			log.Info("running as root; set PUID and PGID to run as your own user")
		}
		return nil
	}
	// Data of version 2 is named as such, before any talk of owners: version 2 ran as root.
	if info, err := os.Lstat(cfg.DataDir); err == nil && info.IsDir() {
		if err := store.RefuseV2(cfg.DataDir); err != nil {
			return err
		}
	}
	if err := prepareDataDir(cfg.DataDir, want); err != nil {
		return err
	}
	groups := []int{want.gid}
	if gid, ok := socketGroup(cfg.Docker); ok && gid != 0 && gid != want.gid {
		groups = append(groups, gid)
	} else if ok && gid == 0 {
		log.Warn("the Docker socket belongs to group root, so it can't be used as " + want.String() +
			"; give the socket its own group, or leave PUID and PGID out")
	}
	if err := change(want, groups); err != nil {
		return err
	}
	log.Info("running as "+want.String(), "groups", groups)
	return nil
}

// planUser decides from PUID and PGID and the user the program started as. It returns the wanted
// user, and whether the program must change to it. Without PUID and PGID, want is empty.
func planUser(environ []string, current identity) (identity, bool, error) {
	want, set, err := wantedUser(environ)
	switch {
	case err != nil:
		return identity{}, false, err
	case !set:
		return identity{}, false, nil
	case want.uid == 0 || want.gid == 0:
		return identity{}, false, errors.New("PUID and PGID can't be 0, which is root; leave both out to run as root")
	case current == want:
		return want, false, nil
	case current.uid != 0:
		return identity{}, false, fmt.Errorf("PUID and PGID are %s, but the program runs as %s and can't change to them; start it as root or as %s", want, current, want)
	}
	return want, true, nil
}

// switchTo changes the groups, the group and the user. Go changes every thread, also those that cgo
// started, because the C library passes the change on. The check in /proc proves it.
func switchTo(want identity, groups []int) error {
	if err := syscall.Setgroups(groups); err != nil {
		return fmt.Errorf("set the groups %v: %w", groups, err)
	}
	if err := syscall.Setgid(want.gid); err != nil {
		return fmt.Errorf("change to group %d: %w", want.gid, err)
	}
	if err := syscall.Setuid(want.uid); err != nil {
		return fmt.Errorf("change to user %d: %w", want.uid, err)
	}
	return threadsAre("/proc/self/task", want)
}

// wantedUser reads PUID and PGID. Both or neither must be set.
func wantedUser(environ []string) (identity, bool, error) {
	var puid, pgid string
	for _, pair := range environ {
		if v, ok := strings.CutPrefix(pair, "PUID="); ok {
			puid = v
		} else if v, ok := strings.CutPrefix(pair, "PGID="); ok {
			pgid = v
		}
	}
	if puid == "" && pgid == "" {
		return identity{}, false, nil
	}
	if puid == "" || pgid == "" {
		return identity{}, false, errors.New("set both PUID and PGID, or neither")
	}
	uid, err := idNumber("PUID", puid)
	if err != nil {
		return identity{}, false, err
	}
	gid, err := idNumber("PGID", pgid)
	if err != nil {
		return identity{}, false, err
	}
	return identity{uid, gid}, true, nil
}

func idNumber(name, v string) (int, error) {
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 || n > math.MaxInt32 {
		return 0, fmt.Errorf("%s: %q is not a user or group number, such as 1000", name, v)
	}
	return int(n), nil
}

// prepareDataDir makes the folder for them when it is missing, gives it to them when it is root's and
// empty, and refuses a folder that belongs to someone else: changing the owner of another person's
// files is not ours to do. The folder is opened once, without following a link, and the rest is done
// on what was opened, so nothing can be swapped in between.
func prepareDataDir(dir string, want identity) error {
	if err := makeDataDir(dir); err != nil {
		return err
	}
	// O_NOFOLLOW: a link that took the folder's place since the look above is refused too. Linux then
	// answers ENOTDIR, as for a file.
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	switch {
	case errors.Is(err, syscall.ENOTDIR), errors.Is(err, syscall.ELOOP):
		return fmt.Errorf("the data folder %s is not a folder, or is a link; point CSM_DATA at the folder itself", dir)
	case err != nil:
		return fmt.Errorf("open the data folder: %w", err)
	}
	f := os.NewFile(uintptr(fd), dir)
	defer func() { _ = f.Close() }()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return fmt.Errorf("look at the data folder: %w", err)
	}
	has := identity{int(st.Uid), int(st.Gid)}
	if has.uid == want.uid {
		return nil
	}
	if has.uid == 0 {
		names, err := f.Readdirnames(1)
		if len(names) == 0 && (err == nil || errors.Is(err, io.EOF)) {
			if err := syscall.Fchown(fd, want.uid, want.gid); err != nil {
				return fmt.Errorf("give the data folder to %s: %w", want, err)
			}
			return nil
		}
	}
	return fmt.Errorf("the data folder %s belongs to %s, but PUID and PGID are %s; give the folder to %s, or set PUID and PGID to its owner", dir, has, want, want)
}

// makeDataDir makes a missing data folder. A link is refused: the owner of its target is not ours to
// change.
func makeDataDir(dir string) error {
	info, err := os.Lstat(dir)
	switch {
	case err == nil && info.Mode()&os.ModeSymlink != 0:
		return fmt.Errorf("the data folder %s is a link; point CSM_DATA at the folder itself", dir)
	case err == nil || !errors.Is(err, os.ErrNotExist):
		return nil // what else is wrong, the open says
	}
	// Missing parents stay open to everyone, as folders usually are; only the data folder is closed.
	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil { //nolint:gosec // G301: parents must be passable
		return fmt.Errorf("make the folder of %s: %w", dir, err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return fmt.Errorf("make the data folder: %w", err)
	}
	return nil
}

// socketGroup is the group of the Docker socket, when Docker is reached through one that exists.
func socketGroup(docker string) (int, bool) {
	u, err := url.Parse(docker)
	if err != nil || u.Scheme != "unix" {
		return 0, false
	}
	info, err := os.Stat(u.Path)
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		return 0, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Gid), true
}

// threadsAre checks in /proc that every thread runs as want, in no group 0, and without capabilities.
func threadsAre(proc string, want identity) error {
	tasks, err := filepath.Glob(filepath.Join(proc, "*", "status"))
	if err != nil || len(tasks) == 0 {
		return fmt.Errorf("can't read the threads in %s to check the change to %s", proc, want)
	}
	for _, task := range tasks {
		status, err := os.ReadFile(task)
		if err != nil {
			return fmt.Errorf("check thread %s: %w", filepath.Base(filepath.Dir(task)), err)
		}
		if !threadIs(string(status), want) {
			return fmt.Errorf("thread %s still runs with other rights than %s; stopping", filepath.Base(filepath.Dir(task)), want)
		}
	}
	return nil
}

// threadIs reads one thread's status: want in all four places of Uid and Gid, no group 0, and no
// permitted, effective or ambient capability. A line that is missing counts as wrong.
func threadIs(status string, want identity) bool {
	expect := map[string]string{"Uid": strconv.Itoa(want.uid), "Gid": strconv.Itoa(want.gid)}
	seen := 0
	for line := range strings.SplitSeq(status, "\n") {
		key, value, _ := strings.Cut(line, ":")
		fields := strings.Fields(value)
		switch key {
		case "Uid", "Gid":
			seen++
			if len(fields) != 4 || slices.ContainsFunc(fields, func(f string) bool { return f != expect[key] }) {
				return false
			}
		case "Groups":
			if slices.Contains(fields, "0") {
				return false
			}
		case "CapPrm", "CapEff", "CapAmb":
			seen++
			if len(fields) != 1 || strings.Trim(fields[0], "0") != "" {
				return false
			}
		}
	}
	return seen == 5
}
