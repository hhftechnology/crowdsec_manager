package agent

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/hhftechnology/crowdsec-manager/internal/helper/link"
	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

// exec runs one of the allowed commands. Its arguments stand in the body, and its input after them.
func (s *server) exec(ctx context.Context, r *http.Request, a *link.Answer, p *place) (link.Result, error) {
	argv, err := link.ReadArgs(r.Body)
	if err != nil {
		return link.Result{}, err
	}
	if !slices.Contains(p.Commands, argv[0]) {
		return link.Result{}, fmt.Errorf("command %q in service %q: %w", argv[0], p.Name, host.ErrNotAllowed)
	}
	if startsProgram(argv) {
		return link.Result{}, fmt.Errorf("cscli with --crowdsec, which starts any program: %w", host.ErrNotAllowed)
	}
	var stdin io.Reader
	if r.URL.Query().Get("input") == "true" {
		stdin = r.Body
	}
	return link.Result{}, p.host.Exec(ctx, p.target(), argv, stdin, a.Output(), a.Errors())
}

// startsProgram finds the option of "cscli explain" that names the program to run. cscli knows no short
// form of it. In text that only looks like it, the refusal does no harm.
func startsProgram(argv []string) bool {
	return argv[0] == "cscli" && slices.ContainsFunc(argv, func(arg string) bool {
		return arg == "--crowdsec" || strings.HasPrefix(arg, "--crowdsec=")
	})
}

// file takes a turn at holding a file in memory. The caller calls done when it is gone.
func (s *server) file(ctx context.Context, r *http.Request, p *place) (path string, done func(), err error) {
	path = r.URL.Query().Get("path")
	if p.files == nil || len(p.Folders) == 0 {
		return "", nil, fmt.Errorf("files of service %q: %w", p.Name, host.ErrNotAllowed)
	}
	select {
	case s.files <- struct{}{}:
		return path, func() { <-s.files }, nil
	case <-ctx.Done():
		return "", nil, fmt.Errorf("wait for other files: %w", ctx.Err())
	}
}

func (s *server) readFile(ctx context.Context, r *http.Request, a *link.Answer, p *place) (link.Result, error) {
	path, done, err := s.file(ctx, r, p)
	if err != nil {
		return link.Result{}, err
	}
	defer done()
	data, err := p.files.ReadFile(ctx, p.target(), path)
	if err == nil {
		_, err = a.Output().Write(data)
	}
	return link.Result{}, err
}

// writeFile begins only when the whole text is here, so a line that breaks on the way changes nothing.
func (s *server) writeFile(ctx context.Context, r *http.Request, _ *link.Answer, p *place) (link.Result, error) {
	if r.ContentLength > maxFile {
		return link.Result{}, host.ErrTooLarge
	}
	if r.ContentLength < 0 {
		return link.Result{}, errors.New("a file without its length")
	}
	mode, err := strconv.ParseUint(r.URL.Query().Get("mode"), 8, 32)
	if err != nil || fs.FileMode(mode)&^fs.ModePerm != 0 {
		return link.Result{}, errors.New("the mode of a file must be three octal digits")
	}
	if mode&0o111 != 0 && !p.Programs {
		return link.Result{}, fmt.Errorf("mode %o would make the file a program: %w", mode, host.ErrNotAllowed)
	}
	seen, err := lastSeen(r)
	if err != nil {
		return link.Result{}, err
	}
	path, done, err := s.file(ctx, r, p)
	if err != nil {
		return link.Result{}, err
	}
	defer done()
	data := make([]byte, r.ContentLength)
	if _, err := io.ReadFull(r.Body, data); err != nil {
		return link.Result{}, fmt.Errorf("receive the new text: %w", err)
	}
	return link.Result{}, p.files.WriteFile(ctx, p.target(), path, data, fs.FileMode(mode), seen)
}

// lastSeen is what the manager believes to be in the file, or nil if it did not say.
func lastSeen(r *http.Request) (*host.Sum, error) {
	query := r.URL.Query()
	if !query.Has("seen") {
		return nil, nil
	}
	raw, err := hex.DecodeString(query.Get("seen"))
	if err != nil || len(raw) != len(host.Sum{}) {
		return nil, errors.New("what was last seen in the file is not a SHA-256")
	}
	return new(host.Sum(raw)), nil
}
