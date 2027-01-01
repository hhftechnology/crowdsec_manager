package docker

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"net/http"
	"testing"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

func TestReadFile(t *testing.T) {
	e := newEngine(t)
	b := e.add("crowdsec", "1", nil)
	full := bytes.Repeat([]byte("x"), 4<<20)
	b.files["/etc/full"] = &file{data: full}
	b.files["/etc/empty"] = &file{}
	b.files["/etc/link"] = &file{link: "/etc/full"}
	b.files["/etc/broken"] = &file{link: "/etc/nothing"}
	b.files["/etc/loop"] = &file{link: "/etc/loop"}
	c := serve(t, e)
	for p, want := range map[string][]byte{"/etc/full": full, "/etc/link": full, "/etc/empty": {}} {
		got, err := c.ReadFile(t.Context(), "crowdsec", p)
		if err != nil {
			t.Fatal(err)
		}
		mustEqual(t, p, got, want)
	}
	for _, p := range []string{"/etc/nothing", "/etc/broken"} {
		if _, err := c.ReadFile(t.Context(), "crowdsec", p); !errors.Is(err, host.ErrNotFound) {
			t.Errorf("%s: %v", p, err)
		}
	}
	// Docker drops ".." before it follows links, so it would read another file than the container does.
	for _, p := range []string{"/etc/alias/../full", "/..", "/etc/.."} {
		if _, err := c.ReadFile(t.Context(), "crowdsec", p); !errors.Is(err, host.ErrNotAllowed) {
			t.Errorf("%s: %v", p, err)
		}
	}
	for _, p := range []string{"/etc", "/etc/loop", "etc/full", ""} {
		if _, err := c.ReadFile(t.Context(), "crowdsec", p); err == nil {
			t.Errorf("%q: no error", p)
		}
	}
}

// onlyArchive is an engine that answers every question for a file with write.
func onlyArchive(t *testing.T, write func(io.Writer)) http.Handler {
	e := newEngine(t)
	e.add("crowdsec", "1", nil)
	e.HandleFunc("GET /v1.44/containers/1/archive", func(w http.ResponseWriter, _ *http.Request) { write(w) })
	return e
}

func TestReadFileTooLarge(t *testing.T) {
	sent := make(chan int64, 1)
	c := serve(t, onlyArchive(t, func(w io.Writer) {
		const size = 5 << 20
		tw := tar.NewWriter(w)
		_ = tw.WriteHeader(&tar.Header{Name: "big", Typeflag: tar.TypeReg, Size: size})
		n, _ := io.Copy(tw, io.LimitReader(zeros{}, size))
		sent <- n
	}))
	if _, err := c.ReadFile(t.Context(), "crowdsec", "/big"); !errors.Is(err, host.ErrTooLarge) {
		t.Fatalf("got %v", err)
	}
	if n := <-sent; n > 4<<20 {
		t.Fatalf("%d bytes were read", n)
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func TestReadFileCutOff(t *testing.T) {
	c := serve(t, onlyArchive(t, func(w io.Writer) {
		tw := tar.NewWriter(w)
		_ = tw.WriteHeader(&tar.Header{Name: "f", Typeflag: tar.TypeReg, Size: 100})
		_, _ = io.WriteString(tw, "half")
	}))
	if got, err := c.ReadFile(t.Context(), "crowdsec", "/f"); err == nil {
		t.Fatalf("half a file was returned: %q", got)
	}
}
