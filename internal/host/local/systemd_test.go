package local_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

// fake puts a program first on PATH. It notes each call in the returned file and then runs body.
func fake(t *testing.T, name, body string) (calls string) {
	t.Helper()
	dir := t.TempDir()
	calls = filepath.Join(dir, "calls")
	script := fmt.Sprintf("#!/bin/sh\necho \"TZ=$TZ LC_ALL=$LC_ALL $*\" >> '%s'\n%s\n", calls, body)
	if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	return calls
}

func lines(t *testing.T, file string) []string {
	t.Helper()
	b, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

func show(load, active, since string) string {
	return fmt.Sprintf("echo LoadState=%s; echo ActiveState=%s; echo 'ActiveEnterTimestamp=%s'", load, active, since)
}

const showCall = "TZ=UTC LC_ALL=C show --property=LoadState,ActiveState,ActiveEnterTimestamp -- crowdsec.service"

func TestServiceStatus(t *testing.T) {
	// Another time zone here must not move the time.
	t.Setenv("TZ", "Asia/Tokyo")
	started := time.Date(2027, 1, 1, 9, 30, 5, 0, time.UTC)
	for name, c := range map[string]struct {
		show string
		want host.Status
		fail bool
		is   error
	}{
		"running":       {show: show("loaded", "active", "Fri 2027-01-01 09:30:05 UTC"), want: host.Status{Running: true, Since: started}},
		"reloading":     {show: show("loaded", "reloading", "Fri 2027-01-01 09:30:05 UTC"), want: host.Status{Running: true, Since: started}},
		"stopped":       {show: show("loaded", "inactive", "Fri 2027-01-01 09:30:05 UTC")},
		"never started": {show: show("loaded", "inactive", "")},
		"failed":        {show: show("loaded", "failed", "n/a")},
		"starting":      {show: show("loaded", "activating", "")},
		"missing":       {show: show("not-found", "inactive", ""), is: host.ErrNotFound},
		"odd time":      {show: show("loaded", "active", "gestern"), fail: true},
		"no answer":     {show: "true", fail: true},
		"no systemd":    {show: "echo 'not booted with systemd' >&2; exit 1", fail: true},
	} {
		t.Run(name, func(t *testing.T) {
			calls := fake(t, "systemctl", c.show)
			got, err := newHost(t).Service(t.Context(), "crowdsec.service", host.ActionStatus)
			if (err != nil) != (c.fail || c.is != nil) || (c.is != nil && !errors.Is(err, c.is)) {
				t.Fatalf("err = %v", err)
			}
			if got.Running != c.want.Running || !got.Since.Equal(c.want.Since) {
				t.Errorf("status = %+v, want %+v", got, c.want)
			}
			if got := lines(t, calls); !slices.Equal(got, []string{showCall}) {
				t.Errorf("calls = %q", got)
			}
		})
	}
}

func TestServiceActions(t *testing.T) {
	for _, action := range []host.Action{host.ActionReload, host.ActionRestart} {
		t.Run(string(action), func(t *testing.T) {
			calls := fake(t, "systemctl", show("loaded", "active", "Fri 2027-01-01 09:30:05 UTC"))
			got, err := newHost(t).Service(t.Context(), "crowdsec.service", action)
			if err != nil || !got.Running {
				t.Fatalf("status = %+v, %v", got, err)
			}
			// The state is asked again afterwards: success is not reported before it is checked.
			want := []string{showCall, "TZ=UTC LC_ALL=C --no-ask-password " + string(action) + " -- crowdsec.service", showCall}
			if got := lines(t, calls); !slices.Equal(got, want) {
				t.Errorf("calls = %q\nwant %q", got, want)
			}
		})
	}
}

func TestUnitNames(t *testing.T) {
	fake(t, "systemctl", show("loaded", "inactive", ""))
	for _, unit := range []string{"crowdsec", "php8.2-fpm.service", "site@one.service", `a\x2db:c_d.service`} {
		if _, err := newHost(t).Service(t.Context(), unit, host.ActionStatus); err != nil {
			t.Errorf("unit %q: %v", unit, err)
		}
	}
}

func TestServiceActionFails(t *testing.T) {
	fake(t, "systemctl", `case "$*" in *restart*) echo 'Job failed' >&2; exit 3;; esac; `+show("loaded", "active", "Fri 2027-01-01 09:30:05 UTC"))
	_, err := newHost(t).Service(t.Context(), "crowdsec.service", host.ActionRestart)
	exit, ok := errors.AsType[*host.ExitError](err)
	if !ok || exit.Code != 3 || exit.Stderr != "Job failed\n" {
		t.Errorf("err = %#v, want code 3 with what systemctl said", err)
	}
}

func TestServiceMissingUnitIsNotRestarted(t *testing.T) {
	calls := fake(t, "systemctl", show("not-found", "inactive", ""))
	_, err := newHost(t).Service(t.Context(), "crowdsec.service", host.ActionRestart)
	if !errors.Is(err, host.ErrNotFound) {
		t.Errorf("err = %v, want ErrNotFound", err)
	}
	if got := lines(t, calls); len(got) != 1 {
		t.Errorf("calls = %q, want only the question", got)
	}
}

func TestBadUnitOrActionRunsNothing(t *testing.T) {
	systemctl, journalctl := fake(t, "systemctl", ""), fake(t, "journalctl", "")
	h := newHost(t)
	// systemctl and journalctl read * ? [ as patterns, so "*" would restart everything.
	for _, unit := range []string{"", "-h", "--all", "*", "crowd?ec", "[a-z]", "a b", "a\nb", "a/b", ".service", "poweroff.target", "crowdsec.timer", "php8.2-fpm", strings.Repeat("a", 256)} {
		if _, err := h.Service(t.Context(), unit, host.ActionRestart); !errors.Is(err, host.ErrNotAllowed) {
			t.Errorf("service %q: err = %v, want ErrNotAllowed", unit, err)
		}
		if r, err := h.Logs(t.Context(), unit, time.Time{}, false); !errors.Is(err, host.ErrNotAllowed) {
			t.Errorf("logs %q: err = %v, want ErrNotAllowed", unit, err)
			if r != nil {
				_ = r.Close()
			}
		}
	}
	for _, action := range []host.Action{"", "stop", "--help"} {
		if _, err := h.Service(t.Context(), "crowdsec.service", action); err == nil {
			t.Errorf("action %q was accepted", action)
		}
	}
	if got := append(lines(t, systemctl), lines(t, journalctl)...); len(got) != 0 {
		t.Errorf("calls = %q, want none", got)
	}
}

func TestLogs(t *testing.T) {
	t.Setenv("TZ", "Asia/Tokyo")
	since := time.Date(2027, 1, 1, 9, 30, 5, 123456789, time.FixedZone("x", 3600))
	const start = "--no-pager --quiet --output=cat --unit=crowdsec.service"
	for name, c := range map[string]struct {
		since  time.Time
		follow bool
		want   string
	}{
		"since":      {since, false, start + " --since=@1798792205.123456"},
		"everything": {time.Time{}, false, start},
		"follow":     {since, true, start + " --since=@1798792205.123456 --follow --no-tail"},
	} {
		t.Run(name, func(t *testing.T) {
			calls := fake(t, "journalctl", "echo one; echo two; echo careful >&2")
			check := noNewGoroutines(t)
			r, err := newHost(t).Logs(t.Context(), "crowdsec.service", c.since, c.follow)
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(r)
			if err != nil || string(got) != "one\ntwo\n" {
				t.Errorf("logs = %q, %v", got, err)
			}
			if err := r.Close(); err != nil {
				t.Errorf("close: %v", err)
			}
			check()
			if got := lines(t, calls); len(got) != 1 || !strings.HasSuffix(got[0], " "+c.want) || strings.Count(got[0], "--") != strings.Count(c.want, "--") {
				t.Errorf("calls = %q, want %q", got, c.want)
			}
		})
	}
}

func TestLogsReportFailure(t *testing.T) {
	fake(t, "journalctl", "echo half; echo 'No access' >&2; exit 1")
	r, err := newHost(t).Logs(t.Context(), "crowdsec.service", time.Time{}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	got, err := io.ReadAll(r)
	exit, ok := errors.AsType[*host.ExitError](err)
	if string(got) != "half\n" || !ok || exit.Code != 1 || exit.Stderr != "No access\n" {
		t.Errorf("logs = %q, %v, want the output and then an ExitError", got, err)
	}
}

func TestLogsWithoutJournalctl(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	if _, err := newHost(t).Logs(t.Context(), "crowdsec.service", time.Time{}, false); !errors.Is(err, host.ErrNotFound) {
		t.Errorf("err = %v, want ErrNotFound", err)
	}
}

func TestLogsCloseStopsFollowing(t *testing.T) {
	// The fake starts a process of its own, so this also shows that the whole group ends.
	fake(t, "journalctl", "sleep 300 & echo $! $$; wait")
	check := noNewGoroutines(t)
	r, err := newHost(t).Logs(t.Context(), "crowdsec.service", time.Time{}, true)
	if err != nil {
		t.Fatal(err)
	}
	child, parent := readPIDs(t, r)

	// A page closes while its reader waits for the next line.
	read := make(chan error, 1)
	go func() {
		_, err := io.ReadAll(r)
		read <- err
	}()
	for range 2 {
		if err := r.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
	}
	if err := <-read; !errors.Is(err, os.ErrClosed) {
		t.Errorf("read after close: err = %v, want ErrClosed", err)
	}
	waitGone(t, parent)
	waitGone(t, child)
	check()
}

// Nobody reads any more, so Close alone has to collect the process.
func TestLogsCloseWaits(t *testing.T) {
	fake(t, "journalctl", "echo 1 $$; exec sleep 300")
	check := noNewGoroutines(t)
	r, err := newHost(t).Logs(t.Context(), "crowdsec.service", time.Time{}, true)
	if err != nil {
		t.Fatal(err)
	}
	_, pid := readPIDs(t, r)
	if err := r.Close(); err != nil {
		t.Errorf("close: %v", err)
	}
	if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
		t.Errorf("signal to journalctl after Close: %v, want no such process, not even a zombie", err)
	}
	check()
}

func TestLogsCancelled(t *testing.T) {
	fake(t, "journalctl", "echo 1 $$; exec sleep 300")
	check := noNewGoroutines(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	r, err := newHost(t).Logs(ctx, "crowdsec.service", time.Time{}, true)
	if err != nil {
		t.Fatal(err)
	}
	_, pid := readPIDs(t, r)
	cancel()
	if _, err := io.ReadAll(r); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
	if err := r.Close(); err != nil {
		t.Errorf("close: %v", err)
	}
	waitGone(t, pid)
	check()
}
