package local_test

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func readPIDs(t *testing.T, r io.Reader) (a, b int) {
	t.Helper()
	if _, err := fmt.Fscan(r, &a, &b); err != nil {
		t.Fatalf("read process ids: %v", err)
	}
	return a, b
}

// eventually waits for something the system finishes on its own, such as a killed process.
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	limit := time.After(10 * time.Second)
	for !ok() {
		select {
		case <-tick.C:
		case <-limit:
			t.Fatalf("still waiting: %s", what)
		}
	}
}

// waitReaped waits until we have collected our own child, so it is not even a zombie.
func waitReaped(t *testing.T, pid int) {
	t.Helper()
	eventually(t, fmt.Sprintf("process %d is collected", pid), func() bool {
		return errors.Is(syscall.Kill(pid, 0), syscall.ESRCH)
	})
}

// waitGone accepts a zombie only when it is not ours: the system's first process collects those.
func waitGone(t *testing.T, pid int) {
	t.Helper()
	eventually(t, fmt.Sprintf("process %d ends", pid), func() bool {
		if errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
			return true
		}
		stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if err != nil {
			return true
		}
		fields := strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:]))
		return fields[0] == "Z" && fields[1] != fmt.Sprint(os.Getpid())
	})
}

// noNewGoroutines returns a check that as many goroutines run as now.
func noNewGoroutines(t *testing.T) func() {
	before := runtime.NumGoroutine()
	return func() {
		t.Helper()
		eventually(t, "goroutines end", func() bool { return runtime.NumGoroutine() <= before })
	}
}
