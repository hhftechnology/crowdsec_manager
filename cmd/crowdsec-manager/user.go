//go:build linux

package main

import (
	"errors"
	"fmt"
	"io/fs"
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
)

// identity is a user and its group, by number.
type identity struct{ uid, gid int }

func (id identity) String() string { return fmt.Sprintf("%d:%d", id.uid, id.gid) }

// becomeUser runs before anything is opened. With PUID and PGID, a program started as root gives
// them a new data folder, takes the Docker socket's group, and then runs as them in every thread.
// Without them it stays as it was started, and says once how to change that when that is root.
func becomeUser(cfg platform.Config, environ []string, log *slog.Logger) error {
	want, set, err := wantedUser(environ)
	if err != nil {
		return err
	}
	current := identity{os.Geteuid(), os.Getegid()}
	switch {
	case !set && current.uid == 0:
		log.Info("running as root; set PUID and PGID to run as your own user")
		return nil
	case !set, current == want:
		return nil
	case current.uid != 0:
		return fmt.Errorf("PUID and PGID are %s, but the program runs as %s and can't change to them; start it as root or as %s", want, current, want)
	case want.uid == 0:
		return errors.New("PUID is 0, which is root; leave PUID and PGID out to run as root")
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
	if err := switchTo(want, groups); err != nil {
		return err
	}
	log.Info("running as "+want.String(), "groups", groups)
	return nil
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

// prepareDataDir makes the folder for them when it is missing, gives it to them when it is new and
// empty, and refuses a folder that belongs to someone else: changing the owner of another person's
// files is not ours to do.
func prepareDataDir(dir string, want identity) error {
	info, err := os.Stat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("make the data folder: %w", err)
		}
		return chownDir(dir, want)
	}
	if err != nil {
		return fmt.Errorf("look at the data folder: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("the data folder %s is not a folder", dir)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("can't read the owner of %s", dir)
	}
	has := identity{int(st.Uid), int(st.Gid)}
	if has.uid == want.uid {
		return nil
	}
	if has.uid == 0 {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return fmt.Errorf("look in the data folder: %w", err)
		}
		if len(entries) == 0 {
			return chownDir(dir, want)
		}
	}
	return fmt.Errorf("the data folder %s belongs to %s, but PUID and PGID are %s; give the folder to %s, or set PUID and PGID to its owner", dir, has, want, want)
}

func chownDir(dir string, to identity) error {
	if err := os.Lchown(dir, to.uid, to.gid); err != nil {
		return fmt.Errorf("give the data folder to %s: %w", to, err)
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
	if err != nil || info.Mode()&fs.ModeSocket == 0 {
		return 0, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Gid), true
}

// threadsAre checks in /proc that every thread runs as want, and that none is in group 0.
func threadsAre(proc string, want identity) error {
	tasks, err := filepath.Glob(filepath.Join(proc, "*", "status"))
	if err != nil || len(tasks) == 0 {
		return fmt.Errorf("can't read the threads in %s to check the change to %s", proc, want)
	}
	uid, gid := strconv.Itoa(want.uid), strconv.Itoa(want.gid)
	for _, task := range tasks {
		status, err := os.ReadFile(task)
		if err != nil {
			return fmt.Errorf("check thread %s: %w", filepath.Base(filepath.Dir(task)), err)
		}
		if !threadIs(string(status), uid, gid) {
			return fmt.Errorf("thread %s still runs with other rights than %s; stopping", filepath.Base(filepath.Dir(task)), want)
		}
	}
	return nil
}

func threadIs(status, uid, gid string) bool {
	seen := 0
	for line := range strings.SplitSeq(status, "\n") {
		key, value, _ := strings.Cut(line, ":")
		fields := strings.Fields(value)
		switch key {
		case "Uid":
			seen++
			if len(fields) != 4 || slices.ContainsFunc(fields, func(f string) bool { return f != uid }) {
				return false
			}
		case "Gid":
			seen++
			if len(fields) != 4 || slices.ContainsFunc(fields, func(f string) bool { return f != gid }) {
				return false
			}
		case "Groups":
			if slices.Contains(fields, "0") {
				return false
			}
		}
	}
	return seen == 2
}
