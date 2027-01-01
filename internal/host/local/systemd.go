package local

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

// Service asks systemd about a unit, or reloads or restarts it first. Since is the time a running
// unit started, to the second; a unit that does not run has none.
func (h *Host) Service(ctx context.Context, unit string, a host.Action) (host.Status, error) {
	if err := checkUnit(unit); err != nil {
		return host.Status{}, err
	}
	switch a {
	case host.ActionStatus, host.ActionReload, host.ActionRestart:
	default:
		return host.Status{}, fmt.Errorf("unknown service action %q", a)
	}
	// Asked first for every action: systemctl reports a missing unit only as text.
	status, err := show(ctx, unit)
	if err != nil || a == host.ActionStatus {
		return status, err
	}
	if _, err := systemctl(ctx, "--no-ask-password", string(a), "--", unit); err != nil {
		return host.Status{}, fmt.Errorf("%s %s: %w", a, unit, err)
	}
	return show(ctx, unit)
}

func show(ctx context.Context, unit string) (host.Status, error) {
	out, err := systemctl(ctx, "show", "--property=LoadState,ActiveState,ActiveEnterTimestamp", "--", unit)
	if err != nil {
		return host.Status{}, fmt.Errorf("ask for the state of %s: %w", unit, err)
	}
	props := map[string]string{}
	for line := range strings.Lines(out) {
		key, value, _ := strings.Cut(strings.TrimSpace(line), "=")
		props[key] = value
	}
	if props["LoadState"] == "not-found" {
		return host.Status{}, fmt.Errorf("unit %s: %w", unit, host.ErrNotFound)
	}
	switch props["ActiveState"] {
	case "":
		return host.Status{}, fmt.Errorf("ask for the state of %s: systemctl did not say", unit)
	case "active", "reloading", "refreshing":
	default:
		return host.Status{}, nil
	}
	since, err := time.Parse("Mon 2006-01-02 15:04:05 UTC", props["ActiveEnterTimestamp"])
	if err != nil {
		return host.Status{}, fmt.Errorf("read when %s started: %w", unit, err)
	}
	return host.Status{Running: true, Since: since}, nil
}

// systemctl runs with UTC and no language, so that times have one form. Its own option for that
// is missing on older systems.
func systemctl(ctx context.Context, args ...string) (string, error) {
	cmd := command(ctx, append([]string{"systemctl"}, args...)...)
	cmd.Env = append(cmd.Env, "TZ=UTC", "LC_ALL=C")
	var out bytes.Buffer
	err := run(ctx, cmd, nil, &out, nil)
	return out.String(), err
}

// checkUnit accepts the characters systemd allows, because anything else could be an option or a
// pattern: "systemctl restart *" restarts everything. Of the types it accepts only services:
// restarting poweroff.target turns the machine off.
func checkUnit(unit string) error {
	name, service := strings.CutSuffix(unit, ".service")
	ok, err := regexp.MatchString(`^[A-Za-z0-9:_.\\@][A-Za-z0-9:_.\\@-]*$`, name)
	if err != nil || !ok || len(unit) > 255 || (!service && strings.Contains(name, ".")) {
		return fmt.Errorf("unit name %q: %w", unit, host.ErrNotAllowed)
	}
	return nil
}

// Logs streams what the unit wrote to the journal and what systemd wrote about it, such as "Started",
// without times or names in front. A zero since means from the start. systemd keeps no list of past
// units, so an unknown one just has no lines.
func (h *Host) Logs(ctx context.Context, unit string, since time.Time, follow bool) (io.ReadCloser, error) {
	if err := checkUnit(unit); err != nil {
		return nil, err
	}
	argv := []string{"journalctl", "--no-pager", "--quiet", "--output=cat", "--unit=" + unit}
	if !since.IsZero() {
		argv = append(argv, fmt.Sprintf("--since=@%d.%06d", since.Unix(), since.Nanosecond()/1000))
	}
	if follow {
		argv = append(argv, "--follow", "--no-tail") // following alone begins at the last 10 lines
	}
	ctx, cancel := context.WithCancel(ctx)
	cmd := command(ctx, argv...)
	l := &logs{cancel: cancel}
	cmd.Stderr = &l.stderr
	out, err := cmd.StdoutPipe()
	if err == nil {
		err = cmd.Start()
	}
	if err != nil {
		defer cancel()
		return nil, fmt.Errorf("read the log of %s: %w", unit, notStarted(err))
	}
	l.out = out
	l.wait = sync.OnceValue(func() error { return l.ended(ctx, cmd) })
	return l, nil
}

// logs is a running journalctl. Whoever reads to the end or closes waits for the process.
type logs struct {
	out    io.Reader
	stderr tail
	cancel context.CancelFunc
	closed atomic.Bool
	wait   func() error
}

func (l *logs) ended(ctx context.Context, cmd *exec.Cmd) error {
	err := failure(ctx, wait(ctx, cmd), &l.stderr)
	l.cancel()
	return err
}

func (l *logs) Read(p []byte) (int, error) {
	n, err := l.out.Read(p)
	if err == nil {
		return n, nil
	}
	ended := l.wait()
	if l.closed.Load() {
		return n, os.ErrClosed
	}
	if ended != nil {
		return n, fmt.Errorf("read a log: %w", ended)
	}
	if errors.Is(err, os.ErrClosed) {
		return n, io.EOF // read again after the end
	}
	return n, err
}

// Close stops journalctl and returns when it is gone. It may be called while a Read waits.
func (l *logs) Close() error {
	l.closed.Store(true)
	l.cancel()
	_ = l.wait() // it was told to stop, so how it ended says nothing
	return nil
}
