package docker

import (
	"archive/tar"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

// WriteFile replaces a file whole, or changes nothing and returns an error. The owner and group of
// an existing file stay; a new file belongs to root. Only the permission bits of mode are used.
//
// The new text goes beside the file first and is then moved over it. For that the container must run
// and have mkdir, rmdir, touch, chgrp, chmod, tee, sync, mv -T, rm and stat. Without a sync that
// takes a file, the error is host.ErrNotDurable. These are host.ErrNotAllowed: a file that is mounted
// by itself, since nothing can be moved over a mount; a file on a tmpfs, which Docker does not see;
// and a path through a link that belongs neither to root nor to the owner of the file.
//
// If Docker or the container hangs for more than 5 seconds during the move, the error does not say
// which file is there: it can be the new one. If the container, Docker or this program stops in the
// middle, "<name>.csm-<random>" can stay beside the file, as an empty folder, an empty file or with
// the new text.
//
// What is left: Docker and the container look a path up again for every step. If a user other than
// root may change the folder of a file that is new or root's, or a folder above it, that user can
// swap it for a link while we write. Then our text, as a file of root with the mode asked for, goes
// into the folder they chose, where it replaces any file of the same name or is a new one. Or they
// swap back before we clean up, and the text or an empty folder stays there as
// "<name>.csm-<random>". The link lets them choose the folder, but not the name or the text. They
// get no file of their own there, unless they swap in the very instant of the move. Only a folder
// that is root's alone, like all above it, rules this out. It can't happen to an existing file of a
// user: there we work with that user's rights, or nobody else can change the folder.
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
	head := &tar.Header{Typeflag: tar.TypeReg, Mode: int64(mode.Perm()), Size: int64(len(data)), ModTime: time.Now()}
	to, err := c.follow(ctx, b, p)
	switch {
	case err == nil:
		old, _, body, err := c.get(ctx, b, to.path)
		if err != nil {
			return err
		}
		_ = body.Close()
		if old.Typeflag != tar.TypeReg {
			return errors.New("not a file")
		}
		head.Uid, head.Gid = old.Uid, old.Gid
	case !errors.Is(err, host.ErrNotFound) || to.path == "":
		return err
	}
	if err := to.allowed(head.Uid); err != nil {
		return err
	}
	if slices.ContainsFunc(b.Mounts, func(m Mount) bool { return m.Destination == to.path || m.Destination == path.Clean(p) }) {
		return fmt.Errorf("%s is mounted as a single file, so it can't be replaced; mount its folder instead: %w", to.path, host.ErrNotAllowed)
	}
	w := &write{client: c, box: b, path: to.path, temp: to.path + ".csm-" + rand.Text(), owner: "0"}
	if head.Uid != 0 {
		w.owner = fmt.Sprintf("%d:%d", head.Uid, head.Gid)
	}
	head.Name = path.Base(w.temp)
	return w.run(ctx, head, data)
}

// write is one WriteFile on its way.
type write struct {
	client     *Client
	box        found
	path, temp string
	owner      string // of the file, for running commands
	user       string // who works in the folder: root or the owner
	untouched  bool   // the first command was refused, so there is nothing to clean up
}

// run does all steps. Docker can't stop a command, so one we left could still act after our
// cleanup. That is why commands do not end with ctx, only with their own limit.
func (w *write) run(ctx context.Context, head *tar.Header, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	late := context.WithoutCancel(ctx)
	send := w.sendAsRoot
	if w.user = w.chooseUser(late); w.user != "0" {
		send = w.sendAsOwner
	}
	err := send(ctx, head, data)
	var notDurable error
	if err == nil {
		notDurable = w.syncFile(late)
		err = ctx.Err()
	}
	if err == nil {
		// -T: a folder that took the file's place must not swallow the new one.
		err = w.refused("move the new file into place", w.command(late, w.user, "mv", "-T", "--", w.temp, w.path))
	}
	if err != nil && w.untouched {
		return err
	}
	if err != nil {
		return errors.Join(err, w.cleanUp(late))
	}
	if notDurable == nil {
		notDurable = w.command(late, w.user, "sync", "--", path.Dir(w.path))
	}
	if notDurable != nil {
		return fmt.Errorf("%w: %w", host.ErrNotDurable, notDurable)
	}
	return nil
}

// syncFile puts the new text on the disk. Root without its special rights may not open a file of
// somebody else, and the owner may not get into a folder of root, so where root works both may try.
func (w *write) syncFile(ctx context.Context) error {
	err := w.command(ctx, w.owner, "sync", "--", w.temp)
	if err != nil && w.user != w.owner {
		err = w.command(ctx, w.user, "sync", "--", w.temp)
	}
	return err
}

// chooseUser says who works in the folder. Root may do it if the file is root's, or new and then
// root's too: whatever path it ends up at, nobody is given a file. For the file of somebody else,
// root would be dangerous: that user can swap the folder for a link to one of root's, and would then
// own a file there. So it is root only where nobody else can swap a folder, and else the owner.
func (w *write) chooseUser(ctx context.Context) string {
	if w.owner == "0" || w.foldersAreRoots(ctx) {
		return "0"
	}
	return w.owner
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
	if err := w.pipe(ctx, helperTime, "0", nil, out, argv...); err != nil {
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
