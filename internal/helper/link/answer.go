package link

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"unicode"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

// The body of every answer is a row of chunks: one byte for the kind, two for the length, then the text.
// So both outputs of a command and how it ended fit into one stream, and an answer whose line broke can't
// be taken for a whole one, because its end is missing. Errors go there too: a header has no room for them.
const (
	maxChunk = 32 << 10
	maxText  = 4 << 10
	maxArgs  = 256 << 10
)

// Kind says what a chunk holds.
type Kind byte

// The kinds of chunks.
const (
	Begins Kind = iota + 1 // it worked so far, and output follows whenever there is some
	Output
	Errors // what a command wrote to stderr
	Ends
)

// Chunk is one part of an answer.
type Chunk struct {
	Kind   Kind
	Text   []byte // only until the next one is read
	Result Result // of Ends
}

// Result is how a request ended. The zero value is success.
type Result struct {
	Kind    string       `json:"kind,omitempty"` // of error, see errorKinds
	Error   string       `json:"error,omitempty"`
	Code    int          `json:"code,omitempty"`    // of a command that failed
	Refused int          `json:"refused,omitempty"` // what CrowdSec answered instead of bans
	Status  *host.Status `json:"status,omitempty"`
}

const (
	otherError = "other"
	exitError  = "exit"
)

type errorKind struct {
	name string
	err  error
}

// errorKinds lists the errors that arrive as themselves. An error can be two of them. Then the first counts.
func errorKinds() []errorKind {
	return []errorKind{
		{"not_durable", host.ErrNotDurable}, {"not_allowed", host.ErrNotAllowed}, {"not_found", host.ErrNotFound},
		{"changed", host.ErrChanged}, {"too_large", host.ErrTooLarge},
		{"deadline", context.DeadlineExceeded}, {"canceled", context.Canceled},
	}
}

// Failed is the result for err. What a command wrote to stderr is not in it: that was sent as it came.
func Failed(err error) Result {
	if err == nil {
		return Result{}
	}
	if exit, ok := errors.AsType[*host.ExitError](err); ok {
		return Result{Kind: exitError, Code: exit.Code}
	}
	r := Result{Kind: otherError, Error: printable(err.Error())}
	for _, k := range errorKinds() {
		if errors.Is(err, k.err) {
			r.Kind = k.name
			break
		}
	}
	return r
}

// remoteError keeps the text of the helper and the kind of error that it was.
type remoteError struct {
	text string
	kind error
}

func (e *remoteError) Error() string { return e.text }
func (e *remoteError) Unwrap() error { return e.kind }

// Err is the error that the helper reported, or nil. An *host.ExitError has no Stderr yet.
func (r Result) Err() error {
	switch r.Kind {
	case "":
		if r.Refused != 0 {
			return fmt.Errorf("CrowdSec answered %d", r.Refused)
		}
		return nil
	case exitError:
		return &host.ExitError{Code: r.Code}
	}
	e := &remoteError{text: printable(r.Error)}
	for _, k := range errorKinds() {
		if k.name == r.Kind {
			e.kind = k.err
		}
	}
	if e.text == "" && e.kind != nil {
		e.text = e.kind.Error()
	}
	if e.text == "" {
		e.text = "the helper failed and does not say why"
	}
	return e
}

func (r Result) check() error {
	if err := r.checkError(); err != nil {
		return err
	}
	if r.Refused != 0 && (r.Refused < 100 || r.Refused > 999 || r.Refused == http.StatusOK) {
		return fmt.Errorf("refused with code %d", r.Refused)
	}
	if r.Status != nil && r.Status.Running && r.Status.Since.IsZero() {
		return errors.New("running, but not since when")
	}
	return nil
}

func (r Result) checkError() error {
	if r.Kind == exitError {
		if r.Code < 1 || r.Code > 255 {
			return fmt.Errorf("exit code %d", r.Code)
		}
		return nil
	}
	known := slices.ContainsFunc(errorKinds(), func(k errorKind) bool { return k.name == r.Kind })
	switch {
	case r.Code != 0:
		return errors.New("an exit code without its kind")
	case r.Kind == "" && r.Error != "":
		return errors.New("an error without its kind")
	case r.Kind != "" && r.Kind != otherError && !known:
		return errors.New("an unknown kind of error")
	}
	return nil
}

// printable makes a text fit for one line of a log, and short.
func printable(s string) string {
	s = strings.ToValidUTF8(s[:min(len(s), maxText)], "")
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, s)
}

// Answer writes chunks. Both outputs of a command may be written at the same time.
type Answer struct {
	mu    sync.Mutex
	w     io.Writer
	flush func() error
}

// NewAnswer begins an answer on w. Each chunk leaves at once, so a quiet log does not hold back a line.
func NewAnswer(w http.ResponseWriter) *Answer {
	return &Answer{w: w, flush: http.NewResponseController(w).Flush}
}

func (a *Answer) send(k Kind, text []byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	head := [3]byte{byte(k)}
	binary.BigEndian.PutUint16(head[1:], uint16(len(text))) //nolint:gosec // never more than maxChunk
	if _, err := a.w.Write(head[:]); err != nil {
		return err
	}
	if _, err := a.w.Write(text); err != nil {
		return err
	}
	return a.flush()
}

// Begin says that it works, before there is any output.
func (a *Answer) Begin() error { return a.send(Begins, nil) }

// End must be the last call.
func (a *Answer) End(r Result) error {
	text, err := json.Marshal(r)
	if err != nil {
		return fmt.Errorf("describe a result: %w", err)
	}
	return a.send(Ends, text)
}

// Output takes what a command wrote to stdout, or the text that was asked for.
func (a *Answer) Output() io.Writer { return chunks{a, Output} }

// Errors takes what a command wrote to stderr.
func (a *Answer) Errors() io.Writer { return chunks{a, Errors} }

type chunks struct {
	a    *Answer
	kind Kind
}

func (c chunks) Write(p []byte) (n int, err error) {
	for n < len(p) {
		part := p[n:min(len(p), n+maxChunk)]
		if err := c.a.send(c.kind, part); err != nil {
			return n, err
		}
		n += len(part)
	}
	return n, nil
}

// Reader takes an answer apart. It believes nothing that it can check.
type Reader struct {
	r    io.Reader
	text []byte
}

// NewReader reads the body of an answer.
func NewReader(r io.Reader) *Reader { return &Reader{r: r} }

// Next returns the next chunk. A missing end is an error. After Ends nothing may be read.
func (r *Reader) Next() (Chunk, error) {
	c, err := r.next()
	if errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}
	if err != nil {
		return Chunk{}, fmt.Errorf("read the helper's answer: %w", err)
	}
	return c, nil
}

func (r *Reader) next() (Chunk, error) {
	var head [3]byte
	if _, err := io.ReadFull(r.r, head[:]); err != nil {
		return Chunk{}, err
	}
	c, size := Chunk{Kind: Kind(head[0])}, int(binary.BigEndian.Uint16(head[1:]))
	// An empty text says nothing, and a helper could send such chunks for ever.
	if c.Kind < Begins || c.Kind > Ends || size > maxChunk || (size == 0) != (c.Kind == Begins) {
		return Chunk{}, errors.New("this is not a part of an answer")
	}
	if r.text == nil {
		r.text = make([]byte, maxChunk)
	}
	c.Text = r.text[:size]
	if _, err := io.ReadFull(r.r, c.Text); err != nil || c.Kind != Ends {
		return c, err
	}
	if !bytes.HasPrefix(c.Text, []byte("{")) {
		return Chunk{}, errors.New("its end is not a result")
	}
	if err := json.Unmarshal(c.Text, &c.Result); err != nil {
		return Chunk{}, fmt.Errorf("its end: %w", err)
	}
	if err := c.Result.check(); err != nil {
		return Chunk{}, fmt.Errorf("its end: %w", err)
	}
	return c, nil
}

// PackArgs puts a command in front of its input. Arguments can hold every byte but zero, so that one stands between them.
func PackArgs(argv []string) ([]byte, error) {
	text := strings.Join(argv, "\x00")
	if len(argv) == 0 || strings.Count(text, "\x00") != len(argv)-1 {
		return nil, errors.New("a command needs at least a name, and no zero byte in its arguments")
	}
	if len(text) > maxArgs {
		return nil, fmt.Errorf("the arguments of a command are longer than %d KB", maxArgs>>10)
	}
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(text))), text...), nil //nolint:gosec // never more than maxArgs
}

// ReadArgs is the other side of PackArgs. It reads nothing of the input.
func ReadArgs(r io.Reader) ([]string, error) {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, fmt.Errorf("read a command: %w", err)
	}
	size := binary.BigEndian.Uint32(head[:])
	if size > maxArgs {
		return nil, errors.New("read a command: it is too long")
	}
	text := make([]byte, size)
	if _, err := io.ReadFull(r, text); err != nil {
		return nil, fmt.Errorf("read a command: %w", err)
	}
	return strings.Split(string(text), "\x00"), nil
}
