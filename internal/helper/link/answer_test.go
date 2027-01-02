package link_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/helper/link"
	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

// sent is what the manager gets when the helper does write.
func sent(t *testing.T, write func(*link.Answer) error) []byte {
	t.Helper()
	w := httptest.NewRecorder()
	if err := write(link.NewAnswer(w)); err != nil {
		t.Fatal(err)
	}
	return w.Body.Bytes()
}

func chunk(kind byte, text string) string {
	return string([]byte{kind, byte(len(text) >> 8), byte(len(text))}) + text
}

func TestAnswer(t *testing.T) {
	big := strings.Repeat("0123456789", 10_000)
	since := time.Date(2027, 1, 2, 3, 4, 5, 6, time.UTC)
	raw := sent(t, func(a *link.Answer) error {
		began := a.Begin()
		_, err := io.WriteString(a.Output(), big)
		_, err2 := io.WriteString(a.Errors(), "warning \xff")
		return errors.Join(began, err, err2, a.End(link.Result{Status: &host.Status{Running: true, Since: since}}))
	})
	r := link.NewReader(bytes.NewReader(raw))
	var out, errs strings.Builder
	for i := 0; ; i++ {
		c, err := r.Next()
		if err != nil {
			t.Fatal(err)
		}
		if (i == 0) != (c.Kind == link.Begins) {
			t.Errorf("chunk %d is of kind %d", i, c.Kind)
		}
		if len(c.Text) > 32<<10 {
			t.Errorf("a chunk of %d bytes", len(c.Text))
		}
		switch c.Kind {
		case link.Output:
			out.Write(c.Text)
		case link.Errors:
			errs.Write(c.Text)
		}
		if c.Kind == link.Ends {
			if c.Result.Err() != nil || !c.Result.Status.Running || !c.Result.Status.Since.Equal(since) {
				t.Errorf("result = %+v", c.Result)
			}
			break
		}
	}
	if out.String() != big || errs.String() != "warning \xff" {
		t.Errorf("got %d bytes and %q", out.Len(), errs.String())
	}
}

func TestErrorsGoOverTheLine(t *testing.T) {
	all := []error{
		host.ErrNotFound, host.ErrTooLarge, host.ErrNotAllowed, host.ErrNotDurable, host.ErrChanged, context.Canceled, context.DeadlineExceeded,
	}
	arrives := func(err error) error {
		t.Helper()
		c, readErr := link.NewReader(bytes.NewReader(sent(t, func(a *link.Answer) error { return a.End(link.Failed(err)) }))).Next()
		if readErr != nil {
			t.Fatal(readErr)
		}
		return c.Result.Err()
	}
	for _, want := range all {
		err := arrives(fmt.Errorf("read /etc/x: %w", want))
		for _, other := range all {
			if errors.Is(err, other) != (other == want) {
				t.Errorf("%v arrives as %v", want, err)
			}
		}
		if err.Error() != "read /etc/x: "+want.Error() {
			t.Errorf("text = %q", err)
		}
	}
	for _, code := range []int{1, 127, 255} {
		err := arrives(fmt.Errorf("run: %w", &host.ExitError{Code: code, Stderr: "secret"}))
		if exit, ok := errors.AsType[*host.ExitError](err); !ok || exit.Code != code || exit.Stderr != "" {
			t.Errorf("code %d arrives as %#v", code, err)
		}
	}
	if err := arrives(errors.New("disk\x1b[2J\ngone \xff" + strings.Repeat("x", 1<<20))); err == nil ||
		!strings.HasPrefix(err.Error(), "disk [2J gone ") || len(err.Error()) > 5<<10 {
		t.Errorf("a long and hostile text arrives as %.100q, %d bytes", err, len(err.Error()))
	}
	if err := arrives(nil); err != nil {
		t.Errorf("success arrives as %v", err)
	}
}

// Whatever a helper sends, only a proper end is success.
func TestReaderDistrustsTheHelper(t *testing.T) {
	for name, answer := range map[string]string{
		"nothing":                 "",
		"only output":             chunk(2, "text"),
		"half a head":             "\x02\x00",
		"half a text":             chunk(2, "text")[:5],
		"half an end":             chunk(4, "{}")[:4],
		"unknown kind":            chunk(5, "x"),
		"kind 0":                  chunk(0, "x"),
		"too long":                "\x02\x80\x01" + strings.Repeat("x", 32<<10+1),
		"empty output":            chunk(2, ""),
		"begin with text":         chunk(1, "x"),
		"empty end":               chunk(4, ""),
		"end is a list":           chunk(4, "[]"),
		"end is null":             chunk(4, "null"),
		"more after the result":   chunk(4, "{} {}"),
		"exit code 0":             chunk(4, `{"kind":"exit"}`),
		"exit code 256":           chunk(4, `{"kind":"exit","code":256}`),
		"exit code below 0":       chunk(4, `{"kind":"exit","code":-1}`),
		"exit code without kind":  chunk(4, `{"code":3}`),
		"error without kind":      chunk(4, `{"error":"no"}`),
		"unknown kind of error":   chunk(4, `{"kind":"new"}`),
		"refused with 200":        chunk(4, `{"refused":200}`),
		"refused with 1":          chunk(4, `{"refused":1}`),
		"running since never":     chunk(4, `{"status":{"Running":true}}`),
		"running since yesterday": chunk(4, `{"status":{"Running":true,"Since":"yesterday"}}`),
	} {
		t.Run(name, func(t *testing.T) {
			r := link.NewReader(strings.NewReader(answer))
			c, err := r.Next()
			for err == nil && c.Kind != link.Ends {
				c, err = r.Next()
			}
			if err == nil {
				err = c.Result.Err()
			}
			if err == nil || errors.Is(err, io.EOF) {
				t.Errorf("err = %v", err)
			}
		})
	}
}

func TestArguments(t *testing.T) {
	for _, argv := range [][]string{
		{"cscli"}, {"cscli", ""}, {"", "", ""}, {"a b", "\xff\n", "$(id)", "grüße"}, {"x", strings.Repeat("long", 50_000)},
	} {
		packed, err := link.PackArgs(argv)
		if err != nil {
			t.Fatal(err)
		}
		in := io.MultiReader(bytes.NewReader(packed), strings.NewReader("input"))
		got, err := link.ReadArgs(in)
		if err != nil || !slices.Equal(got, argv) {
			t.Errorf("%.50q became %.50q, %v", argv, got, err)
		}
		if rest, _ := io.ReadAll(in); string(rest) != "input" {
			t.Errorf("input = %q", rest)
		}
	}
	for name, argv := range map[string][]string{"none": nil, "zero byte": {"a\x00b"}, "too long": {strings.Repeat("x", 1<<20)}} {
		if _, err := link.PackArgs(argv); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	for name, raw := range map[string]string{"nothing": "", "half": "\x00\x00\x00\x05ab", "huge": "\xff\xff\xff\xffab"} {
		if got, err := link.ReadArgs(strings.NewReader(raw)); err == nil {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func FuzzReader(f *testing.F) {
	f.Add([]byte(chunk(1, "") + chunk(2, "out") + chunk(3, "err") + chunk(4, `{"kind":"exit","code":3}`)))
	f.Add([]byte("\x02\xff\xff"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		r := link.NewReader(bytes.NewReader(raw))
		for {
			c, err := r.Next()
			if err != nil {
				return
			}
			if c.Kind == link.Ends {
				_ = c.Result.Err()
				return
			}
			if len(c.Text) > 32<<10 {
				t.Fatalf("%d bytes", len(c.Text))
			}
		}
	})
}
