package docker

import (
	"archive/tar"
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// engine is a small Docker: containers with files, and commands that are Go functions.
type engine struct {
	*http.ServeMux
	t *testing.T

	mu       sync.Mutex
	boxes    map[string]*box
	execs    map[string]*proc
	requests []string
}

type box struct {
	id    string
	files map[string]*file
	run   func(*proc) int // nil knows only rm and mv
}

type file struct {
	data     []byte
	mode     int64
	uid, gid int
	link     string // as Docker reports it: absolute, with every link followed
	dir      bool
}

// proc is one command: what Docker was asked, and the connection to the client.
type proc struct {
	Cmd                                     []string
	User                                    string
	AttachStdin, AttachStdout, AttachStderr bool

	box  *box
	in   io.Reader
	conn net.Conn
	code *int
}

func (p *proc) frame(kind byte, text string) []byte {
	head := binary.BigEndian.AppendUint32([]byte{kind, 0, 0, 0}, uint32(len(text)))
	return append(head, text...)
}

func (p *proc) out(kind byte, text string) { _, _ = p.conn.Write(p.frame(kind, text)) }

func newEngine(t *testing.T) *engine {
	e := &engine{ServeMux: http.NewServeMux(), t: t, boxes: map[string]*box{}, execs: map[string]*proc{}}
	e.HandleFunc("GET /v1.44/containers/{name}/archive", e.getArchive)
	e.HandleFunc("PUT /v1.44/containers/{name}/archive", e.putArchive)
	e.HandleFunc("POST /v1.44/containers/{name}/exec", e.createExec)
	e.HandleFunc("POST /v1.44/exec/{id}/start", e.startExec)
	e.HandleFunc("GET /v1.44/exec/{id}/json", e.inspectExec)
	return e
}

func (e *engine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	e.mu.Lock()
	e.requests = append(e.requests, r.Method+" "+r.URL.RequestURI())
	e.mu.Unlock()
	e.ServeMux.ServeHTTP(w, r)
}

func (e *engine) seen() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.requests...)
}

func (e *engine) add(name, id string, run func(*proc) int) *box {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.boxes[name] = &box{id: id, files: map[string]*file{"/etc": {dir: true, mode: 0o755}}, run: run}
	return e.boxes[name]
}

// serve listens on a unix socket of its own and returns a client for it.
func serve(t *testing.T, h http.Handler) *Client {
	t.Helper()
	dir, err := os.MkdirTemp("", "csm") // t.TempDir can be too long for a socket
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "docker.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h}
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close(); <-done })
	c, err := New("unix://" + sock)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func refuse(w http.ResponseWriter, code int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"message": message})
}

func (e *engine) find(w http.ResponseWriter, r *http.Request) *box {
	b := e.boxes[r.PathValue("name")]
	if b == nil {
		refuse(w, 404, "No such container: "+r.PathValue("name"))
	}
	return b
}

func (e *engine) getArchive(w http.ResponseWriter, r *http.Request) {
	e.mu.Lock()
	defer e.mu.Unlock()
	b := e.find(w, r)
	if b == nil {
		return
	}
	p := r.URL.Query().Get("path")
	f := b.files[p]
	if f == nil {
		refuse(w, 404, "Could not find the file "+p)
		return
	}
	h := &tar.Header{Name: path.Base(p), Typeflag: tar.TypeReg, Mode: f.mode, Uid: f.uid, Gid: f.gid, Size: int64(len(f.data))}
	switch {
	case f.link != "":
		h.Typeflag, h.Linkname, h.Size = tar.TypeSymlink, "relative", 0
	case f.dir:
		h.Typeflag = tar.TypeDir
	}
	stat, _ := json.Marshal(map[string]any{"name": h.Name, "linkTarget": f.link})
	w.Header().Set("X-Docker-Container-Path-Stat", base64.StdEncoding.EncodeToString(stat))
	tw := tar.NewWriter(w)
	_ = tw.WriteHeader(h)
	_, _ = tw.Write(f.data)
	_ = tw.Close()
}

func (e *engine) putArchive(w http.ResponseWriter, r *http.Request) {
	tr := tar.NewReader(r.Body)
	h, err := tr.Next()
	if err != nil {
		refuse(w, 400, err.Error())
		return
	}
	data, err := io.ReadAll(tr)
	if err != nil {
		refuse(w, 500, err.Error())
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	b := e.find(w, r)
	if b == nil {
		return
	}
	dir := r.URL.Query().Get("path")
	if d := b.files[dir]; d == nil || !d.dir {
		refuse(w, 404, "Could not find the file "+dir)
		return
	}
	b.files[path.Join(dir, h.Name)] = &file{data: data, mode: h.Mode, uid: h.Uid, gid: h.Gid}
}

func (e *engine) createExec(w http.ResponseWriter, r *http.Request) {
	p := &proc{}
	if err := json.NewDecoder(r.Body).Decode(p); err != nil {
		refuse(w, 400, err.Error())
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if p.box = e.find(w, r); p.box == nil {
		return
	}
	id := p.box.id + "-" + strconv.Itoa(len(e.execs))
	e.execs[id] = p
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]string{"Id": id})
}

func (e *engine) startExec(w http.ResponseWriter, r *http.Request) {
	_, _ = io.Copy(io.Discard, r.Body)
	e.mu.Lock()
	p := e.execs[r.PathValue("id")]
	e.mu.Unlock()
	if p == nil {
		refuse(w, 404, "No such exec instance")
		return
	}
	if r.Header.Get("Upgrade") != "tcp" {
		e.t.Error("start did not ask for the raw connection")
	}
	conn, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		e.t.Error(err)
		return
	}
	_, _ = io.WriteString(conn, "HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.raw-stream\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
	p.conn, p.in = conn, rw.Reader
	code := e.runProc(p)
	// As in Docker, the output can end a moment before the code is known.
	_ = conn.Close()
	e.mu.Lock()
	p.code = &code
	e.mu.Unlock()
}

func (e *engine) runProc(p *proc) int {
	if p.box.run != nil {
		return p.box.run(p)
	}
	return e.coreutils(p)
}

// coreutils is rm and mv, exactly as WriteFile may use them.
func (e *engine) coreutils(p *proc) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	files := p.box.files
	switch cmd := strings.Join(p.Cmd, " "); {
	case p.User != "0":
		p.out(2, "not user 0")
		return 1
	case strings.HasPrefix(cmd, "rm -f -- ") && len(p.Cmd) == 4:
		if f := files[p.Cmd[3]]; f != nil && f.dir {
			return 1
		}
		delete(files, p.Cmd[3])
		return 0
	case strings.HasPrefix(cmd, "mv -- ") && len(p.Cmd) == 4:
		from, to := p.Cmd[2], p.Cmd[3]
		if files[from] == nil {
			return 1
		}
		if f := files[to]; f != nil && f.dir {
			to = path.Join(to, path.Base(from))
		}
		files[to] = files[from]
		delete(files, from)
		return 0
	}
	p.out(2, fmt.Sprintf("unexpected command %q", p.Cmd))
	return 127
}

func (e *engine) inspectExec(w http.ResponseWriter, r *http.Request) {
	e.mu.Lock()
	defer e.mu.Unlock()
	p := e.execs[r.PathValue("id")]
	if p == nil {
		refuse(w, 404, "No such exec instance")
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"Running": p.code == nil, "ExitCode": p.code})
}

func mustEqual(t *testing.T, what string, got, want []byte) {
	t.Helper()
	if !bytes.Equal(got, want) {
		t.Fatalf("%s: got %d bytes %.60q, want %d bytes %.60q", what, len(got), got, len(want), want)
	}
}
