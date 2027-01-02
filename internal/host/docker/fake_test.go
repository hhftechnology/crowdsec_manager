package docker

import (
	"archive/tar"
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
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
	id      string
	files   map[string]*file
	tmpfs   string   // what is below it exists for commands, but not for the archive calls
	buried  []string // what an archive call wrote below tmpfs, where nobody finds it
	stopped bool
	mounts  []Mount
	run     func(*proc) int // nil knows only the commands of WriteFile
}

// shown says whether the archive calls see a path.
func (b *box) shown(p string) bool { return b.tmpfs == "" || !strings.HasPrefix(p, b.tmpfs+"/") }

type file struct {
	data     []byte
	mode     int64
	uid, gid int
	link     string // where it leads, as written in the link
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
	e.HandleFunc("GET /v1.44/containers/{name}/json", e.inspect)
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
	e.boxes[name] = &box{id: id, files: map[string]*file{"/": {dir: true, mode: 0o755}, "/etc": {dir: true, mode: 0o755}}, run: run}
	return e.boxes[name]
}

// serveTCP is serve over tcp, where a reset can lose what was sent before it.
func serveTCP(t *testing.T, h http.Handler) *Client {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return serveOn(t, l, "tcp://"+l.Addr().String(), h)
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
	return serveOn(t, l, "unix://"+sock, h)
}

func serveOn(t *testing.T, l net.Listener, addr string, h http.Handler) *Client {
	t.Helper()
	srv := &http.Server{Handler: h}
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close(); <-done })
	c, err := New(addr)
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

// find takes a name, an id or the start of an id, as Docker does.
func (e *engine) find(w http.ResponseWriter, r *http.Request) *box {
	name := r.PathValue("name")
	if b := e.boxes[name]; b != nil {
		return b
	}
	for _, b := range e.boxes {
		if strings.HasPrefix(b.id, name) {
			return b
		}
	}
	refuse(w, 404, "No such container: "+name)
	return nil
}

func (e *engine) inspect(w http.ResponseWriter, r *http.Request) {
	e.mu.Lock()
	defer e.mu.Unlock()
	b := e.find(w, r)
	for name, box := range e.boxes {
		if box == b {
			_ = json.NewEncoder(w).Encode(map[string]any{"Id": b.id, "Name": "/" + name, "Mounts": b.mounts, "State": map[string]any{"Running": !b.stopped}})
		}
	}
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
	if f == nil || !b.shown(p) {
		refuse(w, 404, "Could not find the file "+p)
		return
	}
	h := &tar.Header{Name: path.Base(p), Typeflag: tar.TypeReg, Mode: f.mode, Uid: f.uid, Gid: f.gid, Size: int64(len(f.data))}
	stat := map[string]any{"name": h.Name, "mode": fs.FileMode(f.mode)}
	switch {
	case f.link != "":
		h.Typeflag, h.Linkname, h.Size = tar.TypeSymlink, f.link, 0
		stat["mode"], stat["linkTarget"] = fs.ModeSymlink|0o777, path.Join(path.Dir(p), f.link)
		if path.IsAbs(f.link) {
			stat["linkTarget"] = f.link
		}
	case f.dir:
		h.Typeflag = tar.TypeDir
		stat["mode"] = fs.ModeDir | fs.FileMode(f.mode)
	}
	text, _ := json.Marshal(stat)
	w.Header().Set("X-Docker-Container-Path-Stat", base64.StdEncoding.EncodeToString(text))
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
	to := path.Join(dir, h.Name)
	if !b.shown(to) {
		b.buried = append(b.buried, to)
		return
	}
	b.files[to] = &file{data: data, mode: h.Mode, uid: h.Uid, gid: h.Gid}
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

// coreutils is the commands WriteFile may use, exactly as it may use them. Root may do all; others
// may change what is in their own folders.
func (e *engine) coreutils(p *proc) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	files := p.box.files
	last := p.Cmd[len(p.Cmd)-1]
	folder := files[path.Dir(last)]
	allowed := folder != nil && (p.User == "0" || number(p.User, 0) == folder.uid ||
		number(p.User, 1) == folder.gid && folder.mode&0o020 != 0)
	cmd := strings.Join(p.Cmd[:len(p.Cmd)-1], " ")
	if strings.HasPrefix(cmd, "stat -c %u %g %f --") {
		return e.stat(p, p.Cmd[4:])
	}
	if cmd == "sync --" {
		return 0
	}
	if !allowed {
		p.out(2, "permission denied")
		return 1
	}
	old := files[last]
	switch {
	case cmd == "mkdir --" && old == nil:
		files[last] = &file{dir: true}
	case cmd == "rmdir --" && old != nil && old.dir, cmd == "rm --" && old != nil && !old.dir:
		delete(files, last)
	case cmd == "rm -f --" && (old == nil || !old.dir):
		delete(files, last)
	case cmd == "touch --":
		if old != nil && old.link != "" {
			last = old.link // opening a file follows links
		}
		files[last] = &file{mode: 0o666, uid: number(p.User, 0), gid: number(p.User, 1)}
	case strings.HasPrefix(cmd, "chmod -- ") && old != nil:
		old.mode, _ = strconv.ParseInt(p.Cmd[2], 8, 64)
	case strings.HasPrefix(cmd, "chgrp -- ") && old != nil:
		old.gid = number(p.Cmd[2], 0)
	case cmd == "tee --" && old != nil && old.mode == 0o600:
		old.data, _ = io.ReadAll(p.in)
		p.out(1, string(old.data))
	case strings.HasPrefix(cmd, "ln -T -- ") && files[p.Cmd[3]] != nil && old == nil:
		files[last] = files[p.Cmd[3]]
	case strings.HasPrefix(cmd, "mv -T -- ") && files[p.Cmd[3]] != nil && (old == nil || !old.dir):
		files[last] = files[p.Cmd[3]]
		delete(files, p.Cmd[3])
	default:
		p.out(2, fmt.Sprintf("refused %q", p.Cmd))
		return 1
	}
	return 0
}

// number takes one part of "1000:1000".
func number(user string, part int) int {
	n, _ := strconv.Atoi(strings.Split(user+":0", ":")[part])
	return n
}

func (e *engine) stat(p *proc, names []string) int {
	for _, name := range names {
		f := p.box.files[name]
		if f == nil {
			return 1
		}
		kind := int64(0x8000)
		if f.dir {
			kind = 0x4000
		} else if f.link != "" {
			kind = 0xa000
		}
		p.out(1, fmt.Sprintf("%d %d %x\n", f.uid, f.gid, kind|f.mode))
	}
	return 0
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
