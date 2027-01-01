package docker

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

const (
	// helperTime is the limit for each command we run, because a container can make it hang.
	helperTime = 5 * time.Second
	// finishTime is for what must still happen after the caller is gone.
	finishTime = 5 * time.Second
	cleanPause = 200 * time.Millisecond
)

// WriteFile replaces a file whole, or changes nothing and returns an error. The owner of an
// existing file stays; a new file belongs to root. Only the permission bits of mode are used.
//
// The new text goes beside the file first and is then moved over it. So the container must run,
// and have touch, rm, mv -T, stat and sync. Without a sync that takes a file, the error is
// host.ErrNotDurable. A file that is mounted by itself is host.ErrNotAllowed: nothing can be moved
// over a mount.
//
// If Docker or the container hangs for more than 5 seconds during the move, the error does not say
// which file is there: it can be the new one. If the container stops before we cleaned up, the new
// text stays beside the file as "<name>.csm-<random>".
//
// Only users we trust may write in the folder and those above it. Docker looks a path up again for
// each step, so nothing here can rule out a folder that is swapped for a link in between. What that
// can do is limited, see chooseUser. Two things are left. Who owns the folder of a file that is
// root's can send our text to another root-owned file of the same name. And Docker unpacks the new
// file as root: who swaps the folder just before that, and back before we clean up, leaves our text
// in a folder of root, as a file of their own under the random name.
func (c *Client) WriteFile(ctx context.Context, target, path string, data []byte, mode fs.FileMode) error {
	if err := c.writeFile(ctx, target, path, data, mode); err != nil {
		return fmt.Errorf("write %s in %s: %w", path, target, err)
	}
	return nil
}

func (c *Client) writeFile(ctx context.Context, target, p string, data []byte, mode fs.FileMode) error {
	if len(data) > maxFile {
		return host.ErrTooLarge
	}
	b, err := c.find(ctx, target)
	if err != nil {
		return err
	}
	if !b.State.Running || b.State.Paused {
		return errors.New("the container does not run")
	}
	old, err := c.open(ctx, b, p)
	head := &tar.Header{Typeflag: tar.TypeReg, Mode: int64(mode.Perm()), Size: int64(len(data)), ModTime: time.Now()}
	switch {
	case err == nil:
		_ = old.body.Close()
		if old.head.Typeflag != tar.TypeReg {
			return errors.New("not a file")
		}
		head.Uid, head.Gid = old.head.Uid, old.head.Gid
	case !errors.Is(err, host.ErrNotFound) || old.path == "":
		return err
	}
	if slices.ContainsFunc(b.Mounts, func(m Mount) bool { return path.Clean(m.Destination) == old.path }) {
		return fmt.Errorf("%s is mounted as a single file, so it can't be replaced; mount its folder instead: %w", old.path, host.ErrNotAllowed)
	}
	// Who owns a link can point it anywhere, so it may lead only to a file of the same owner.
	if old.link && old.linkOwner != 0 && (old.head == nil || old.linkOwner != head.Uid) {
		return fmt.Errorf("a link of user %d leads to a file that is not theirs: %w", old.linkOwner, host.ErrNotAllowed)
	}
	w := &write{client: c, box: b, path: old.path, temp: old.path + ".csm-" + rand.Text()}
	head.Name = path.Base(w.temp)
	w.user = w.chooseUser(ctx, head.Uid, head.Gid)
	return w.run(ctx, head, data)
}

// write is one WriteFile on its way.
type write struct {
	client     *Client
	box        found
	user       string
	path, temp string
}

func (w *write) run(ctx context.Context, head *tar.Header, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := w.probe(ctx); err != nil {
		return err
	}
	if err := w.replace(ctx, head, data); err != nil {
		return errors.Join(err, w.cleanUp(ctx))
	}
	if err := w.command(ctx, w.user, nil, "sync", "--", w.path, path.Dir(w.path)); err != nil {
		return fmt.Errorf("%w: %w", host.ErrNotDurable, err)
	}
	return nil
}

// chooseUser says who works in the folder. Root may do it if the file is root's, or new and then
// root's too: whatever path it ends up at, nobody is given a file. For the file of somebody else,
// root would be dangerous: that user can swap the folder for a link to one of root's, and would then
// own a file there. So it is root only where nobody else can swap a folder, and else the owner.
func (w *write) chooseUser(ctx context.Context, uid, gid int) string {
	if uid == 0 || w.foldersAreRoots(ctx) {
		return "0"
	}
	return fmt.Sprintf("%d:%d", uid, gid)
}

// foldersAreRoots says whether every folder down to the file is a real one, owned by root and
// writable only by root. If in doubt, it says no.
func (w *write) foldersAreRoots(ctx context.Context) bool {
	argv := []string{"stat", "-c", "%u %f", "--", "/"}
	for i, r := range w.path {
		if r == '/' && i > 0 {
			argv = append(argv, w.path[:i])
		}
	}
	out := &tail{}
	if err := w.command(ctx, "0", out, argv...); err != nil {
		return false
	}
	lines := strings.Split(strings.TrimSpace(string(out.kept)), "\n")
	for _, line := range lines {
		uid, hex, _ := strings.Cut(line, " ")
		mode, err := strconv.ParseUint(hex, 16, 32)
		if err != nil || uid != "0" || mode&0xf000 != 0x4000 || mode&0o022 != 0 {
			return false
		}
	}
	return len(lines) == len(argv)-4
}

// probe makes and removes an empty file before any text is sent. So we know that the folder is
// there, that we can change it and clean up, and that Docker sees the same folder as the container.
func (w *write) probe(ctx context.Context) error {
	err := w.command(ctx, w.user, nil, "touch", "--", w.temp)
	if _, ended := errors.AsType[*host.ExitError](err); ended {
		if there, lookErr := w.client.sees(ctx, w.box, path.Dir(w.temp)); lookErr == nil && !there {
			return fmt.Errorf("the folder: %w", host.ErrNotFound)
		}
		return w.refused("make a file beside it", err)
	}
	if err != nil {
		return errors.Join(err, w.cleanUp(ctx))
	}
	seen, err := w.client.sees(ctx, w.box, w.temp)
	if gone := w.command(ctx, w.user, nil, "rm", "--", w.temp); gone != nil {
		return errors.Join(w.refused("remove a file beside it", gone), w.cleanUp(ctx))
	}
	if err == nil && !seen {
		// Docker would put the text in the folder below the tmpfs, where nobody can see or remove it.
		err = fmt.Errorf("docker can't reach the folder, as on a tmpfs: %w", host.ErrNotAllowed)
	}
	return err
}

// refused explains a command that failed.
func (w *write) refused(what string, err error) error {
	if _, ended := errors.AsType[*host.ExitError](err); ended && w.user != "0" {
		return fmt.Errorf("%s as user %s, %w, the file and its folder should have the same owner: %w", what, w.user, host.ErrNotAllowed, err)
	}
	return fmt.Errorf("%s: %w", what, err)
}

// replace puts the new file beside the old one and moves it over.
func (w *write) replace(ctx context.Context, head *tar.Header, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// Docker may still write a file after we hang up, and then after our cleanup. So an
	// upload that has begun gets a moment to end, also when ctx is cancelled.
	late, cancel := withGrace(ctx, finishTime)
	defer cancel()
	err := w.upload(late, head, data)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return err
	}
	// -T: a folder that took the file's place must not swallow the new one.
	if err := w.command(ctx, w.user, nil, "mv", "-T", "--", w.temp, w.path); err != nil {
		return w.refused("move the new file into place", err)
	}
	return nil
}

func (w *write) upload(ctx context.Context, head *tar.Header, data []byte) error {
	var packed bytes.Buffer
	tw := tar.NewWriter(&packed)
	err := tw.WriteHeader(head)
	if err == nil {
		_, err = tw.Write(data)
	}
	if err == nil {
		err = tw.Close()
	}
	if err != nil {
		return fmt.Errorf("pack the new file: %w", err)
	}
	return w.client.call(ctx, request{
		method: http.MethodPut, path: w.box.call("/archive"), query: url.Values{"path": {path.Dir(w.temp)}},
		body: packed.Bytes(), contentType: "application/x-tar",
	}, nil)
}

// cleanUp removes the new file, which only this write can have made. The second try is root's: in
// a swapped folder the owner may not remove what Docker put there.
func (w *write) cleanUp(ctx context.Context) error {
	late, cancel := context.WithTimeout(context.WithoutCancel(ctx), finishTime)
	defer cancel()
	for user := w.user; ; user = "0" {
		err := w.command(late, user, nil, "rm", "-f", "--", w.temp)
		if err == nil {
			return nil
		}
		pause := time.NewTimer(cleanPause)
		select {
		case <-pause.C:
		case <-late.Done():
			pause.Stop()
			return fmt.Errorf("remove %s: %w", w.temp, err)
		}
	}
}

// command runs one of our own commands. Docker can't stop a command, so one we left could still act
// after our cleanup: it is waited for when ctx ends, up to its own limit.
func (w *write) command(ctx context.Context, user string, stdout io.Writer, argv ...string) error {
	late, cancel := context.WithTimeout(context.WithoutCancel(ctx), helperTime)
	defer cancel()
	err := w.client.exec(late, w.box, user, argv, nil, stdout, nil)
	if late.Err() != nil && err != nil {
		return fmt.Errorf("%s did not end within %v", argv[0], helperTime) // the time of the caller is not over
	}
	return err
}

// withGrace returns a context that ends some time after ctx does.
func withGrace(ctx context.Context, grace time.Duration) (context.Context, context.CancelFunc) {
	late, cancel := context.WithCancel(context.WithoutCancel(ctx))
	stop := context.AfterFunc(ctx, func() {
		timer := time.NewTimer(grace)
		defer timer.Stop()
		select {
		case <-timer.C:
			cancel()
		case <-late.Done():
		}
	})
	return late, func() { stop(); cancel() }
}
