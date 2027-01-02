package hosttest

import (
	"context"
	"errors"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// cancelledWrite cancels at every moment the host looks at its context, from before the first byte
// until the write gets through. A host that empties the file first fails at one of them.
func cancelledWrite(t *testing.T, k kit) {
	file := path.Join(k.folder(t, "cancel"), "file")
	k.write(t, file, "the old file", 0o640)
	data := strings.Repeat("new", 1<<19)

	for looks := 0; ; looks += 1 + looks/4 {
		ctx := cancelAfter(t.Context(), looks)
		err := k.host.WriteFile(ctx, k.target, file, []byte(data), 0o600, nil)
		ctx.cancel()
		if err == nil {
			if looks == 0 {
				t.Fatal("a write that was cancelled before it began went through")
			}
			k.holds(t, file, data, "600")
			return
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled at look %d: err = %v, want context.Canceled", looks, err)
		}
		if k.holds(t, file, "the old file", "640"); t.Failed() {
			t.Fatalf("cancelled at look %d", looks)
		}
	}
}

// countdown is a context that is cancelled once it has been looked at a number of times.
type countdown struct {
	context.Context
	cancel context.CancelFunc
	left   atomic.Int64
}

func cancelAfter(parent context.Context, looks int) *countdown {
	ctx, cancel := context.WithCancel(parent)
	c := &countdown{Context: ctx, cancel: cancel}
	c.left.Store(int64(looks))
	return c
}

func (c *countdown) look() {
	if c.left.Add(-1) < 0 {
		c.cancel()
	}
}

func (c *countdown) Done() <-chan struct{} {
	c.look()
	return c.Context.Done()
}

func (c *countdown) Err() error {
	c.look()
	return c.Context.Err()
}

// cancelledCommand cancels a command that is surely running: it has printed something and never ends.
func cancelledCommand(t *testing.T, k kit) {
	file := path.Join(k.folder(t, "endless"), "file")
	k.write(t, file, "running", 0o600)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	out := &firstWrite{seen: make(chan struct{})}
	done := make(chan error, 1)
	go func() { done <- k.host.Exec(ctx, k.target, []string{"tail", "-f", file}, nil, out, nil) }()

	limit := time.After(30 * time.Second)
	select {
	case <-out.seen:
	case err := <-done:
		t.Fatalf("the command ended by itself: %v", err)
	case <-limit:
		t.Fatal("no output")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
	case <-limit:
		t.Fatal("the command went on after it was cancelled")
	}
}

// firstWrite says when output begins.
type firstWrite struct {
	once sync.Once
	seen chan struct{}
}

func (w *firstWrite) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.seen) })
	return len(p), nil
}
