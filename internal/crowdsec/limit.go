package crowdsec

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// maxItem is far more than one decision or allowlist entry needs, and little enough to hold in memory.
const maxItem = 1 << 20

// itemReader stops an item that never ends. Before each item, its user calls next.
type itemReader struct {
	r    io.Reader
	left int
	last byte // the last byte that was read
}

func (i *itemReader) next() { i.left = maxItem }

func (i *itemReader) Read(p []byte) (int, error) {
	if i.left <= 0 {
		return 0, errors.New("one item is larger than 1 MB")
	}
	n, err := i.r.Read(p[:min(len(p), i.left)])
	if n > 0 {
		i.left -= n
		i.last = p[n-1]
	}
	return n, err
}

// jsonReader reads a JSON document in parts of at most maxItem.
type jsonReader struct {
	in  *itemReader
	dec *json.Decoder
}

func newJSONReader(r io.Reader) *jsonReader {
	in := &itemReader{r: r}
	return &jsonReader{in: in, dec: json.NewDecoder(in)}
}

func (j *jsonReader) more() bool {
	j.in.next()
	return j.dec.More()
}

// token never returns io.EOF: whoever asks for a token expects one.
func (j *jsonReader) token() (json.Token, error) {
	j.in.next()
	t, err := j.dec.Token()
	if errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}
	return t, err
}

func (j *jsonReader) decode(v any) error {
	j.in.next()
	return j.dec.Decode(v)
}

func (j *jsonReader) expect(want json.Delim) error {
	got, err := j.token()
	if err == nil && got != want {
		err = fmt.Errorf("expected %v, got %.100v", want, got)
	}
	return err
}

// object calls read for each name of an object. read takes the value.
func (j *jsonReader) object(read func(name string) error) error {
	if err := j.expect('{'); err != nil {
		return err
	}
	for j.more() {
		t, err := j.token()
		if err != nil {
			return err
		}
		name, _ := t.(string) // the decoder accepts nothing else here
		if err := read(name); err != nil {
			return fmt.Errorf("%.100s: %w", name, err)
		}
	}
	return j.expect('}')
}

// list calls read for each item of a list. null is an empty list.
func (j *jsonReader) list(read func() error) error {
	open, err := j.token()
	if err != nil || open == nil {
		return err
	}
	if open != json.Delim('[') {
		return fmt.Errorf("expected a list, got %.100v", open)
	}
	for j.more() {
		if err := read(); err != nil {
			return err
		}
	}
	return j.expect(']')
}

// skip passes over one value of any size.
func (j *jsonReader) skip() error {
	for depth := 0; ; {
		t, err := j.token()
		if err != nil {
			return err
		}
		switch t {
		case json.Delim('{'), json.Delim('['):
			depth++
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
		if depth == 0 {
			return nil
		}
	}
}

// end checks that nothing follows.
func (j *jsonReader) end() error {
	j.in.next()
	_, err := j.dec.Token()
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err == nil {
		err = errors.New("more text after the end")
	}
	return err
}
