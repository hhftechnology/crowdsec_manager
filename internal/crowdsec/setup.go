package crowdsec

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

// Version returns the version of CrowdSec without the build, such as "1.8.3".
func (c *Cscli) Version(ctx context.Context) (string, error) {
	var version string
	err := c.Run(ctx, nil, func(r io.Reader) error {
		lines := bufio.NewScanner(r)
		for lines.Scan() {
			if text, ok := strings.CutPrefix(lines.Text(), "version:"); ok && version == "" {
				version, _, _ = strings.Cut(strings.TrimPrefix(strings.TrimSpace(text), "v"), "-")
			}
		}
		return lines.Err()
	}, "version")
	if err != nil {
		return "", err
	}
	if ok, _ := regexp.MatchString(`^\d+\.\d+\.\d+$`, version); !ok { // the pattern is fixed, so it has no error
		return "", errors.New("cscli version: no version in the answer")
	}
	return version, nil
}

// AddStreamKey makes a new bouncer key called name for the Stream and returns it. An old key of that name
// stops working, also when making the new one fails.
//
// The key is in no error. What the command printed is left out of them, because the key can be in it.
func (c *Cscli) AddStreamKey(ctx context.Context, name string) (string, error) {
	// --ignore-missing: no key of that name is fine, and every other problem is still an error.
	if err := c.Run(ctx, nil, discard, "bouncers", "delete", "--ignore-missing", "--", name); err != nil {
		return "", fmt.Errorf("remove the old stream key: %w", err)
	}
	var out []byte
	err := c.Run(ctx, nil, func(r io.Reader) (err error) {
		out, err = io.ReadAll(io.LimitReader(r, maxKey+2)) // two more: one for the newline, one to see that it is too long
		return err
	}, "bouncers", "add", "-o", "raw", "--", name)
	if err != nil {
		return "", fmt.Errorf("make a stream key: %w", withoutOutput(err))
	}
	key := strings.TrimSuffix(string(out), "\n")
	if ok, _ := regexp.MatchString(`^[A-Za-z0-9+/=_-]{16,256}$`, key); !ok { // base64 or hexadecimal, in one line
		return "", errors.New("make a stream key: cscli printed something that is not a key")
	}
	return key, nil
}

const maxKey = 256

// withoutOutput keeps of a failed command only what can't hold its output: the exit code, or a known
// reason. The whole chain is replaced, so nobody finds the rest by unwrapping it.
func withoutOutput(err error) error {
	clean := &CommandError{Command: "bouncers add", Message: "failed; the reason is left out, because it can hold the key"}
	if exit, ok := errors.AsType[*host.ExitError](err); ok {
		clean.Err = &host.ExitError{Code: exit.Code}
		clean.Message = fmt.Sprintf("ended with code %d; what it printed is left out, because it can hold the key", exit.Code)
		return clean
	}
	for _, known := range []error{context.DeadlineExceeded, context.Canceled, host.ErrNotFound, host.ErrNotAllowed} {
		if errors.Is(err, known) {
			clean.Err, clean.Message = known, known.Error()
			break
		}
	}
	return clean
}

func discard(r io.Reader) error {
	_, err := io.Copy(io.Discard, r)
	return err
}
