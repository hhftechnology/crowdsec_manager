package banwatch

import (
	"context"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/crowdsec"
)

// silence ends an answer when nothing arrives for a minute. Our own work does not count: a slow disk
// here is not a silent CrowdSec.
type silence struct {
	mu    sync.Mutex // output of a command arrives in another goroutine than the one that stores it
	timer *time.Timer
	busy  bool
}

// work stops the clock until the returned function is called.
func (s *silence) work() (done func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.busy = true
	s.timer.Stop()
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.busy = false
		s.timer.Reset(longestSilence)
	}
}

func (s *silence) heard() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.busy {
		s.timer.Reset(longestSilence)
	}
}

type silenceKey struct{}

// heard says that something arrived for the answer that ctx belongs to. Without an answer it does nothing.
func heard(ctx context.Context) {
	if s, ok := ctx.Value(silenceKey{}).(*silence); ok {
		s.heard()
	}
}

// HearAnswers makes each byte of an answer count as a sign of life. Use it for the client behind Pull:
// much of what CrowdSec sends never becomes a ban, and the worker would take that for silence.
func HearAnswers(next http.RoundTripper) http.RoundTripper { return answers{next} }

type answers struct{ next http.RoundTripper }

func (a answers) RoundTrip(r *http.Request) (*http.Response, error) {
	res, err := a.next.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	heard(r.Context())
	res.Body = heardBody{res.Body, r.Context()}
	return res, nil
}

type heardBody struct {
	io.ReadCloser
	ctx context.Context //nolint:containedctx // it is the one of the request that the body belongs to
}

func (b heardBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 {
		heard(b.ctx)
	}
	return n, err
}

// HearOutput is the same for the commands behind Full and Recent. What they write to stderr does not
// count: cscli complains there again and again while it waits for an API that is not there.
func HearOutput(next crowdsec.Execer) crowdsec.Execer { return commands{next} }

type commands struct{ next crowdsec.Execer }

func (c commands) Exec(ctx context.Context, argv []string, stdin io.Reader, stdout, stderr io.Writer) error {
	return c.next.Exec(ctx, argv, stdin, writerFunc(func(p []byte) (int, error) {
		heard(ctx)
		return stdout.Write(p)
	}), stderr)
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }
