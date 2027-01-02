package docker

import (
	"archive/tar"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

// WriteFile replaces a file whole, or changes nothing and returns an error. The owner and group of
// an existing file stay; a new file belongs to root.
//
// The new text goes beside the file first and is then moved over it. For that the container must run
// and have mkdir, rmdir, touch, chgrp, chmod, tee, sync, mv -T, rm and stat; ln is used if it is there.
// Without a sync that takes a file, the error is host.ErrNotDurable. These are host.ErrNotAllowed: a
// file that is mounted by itself, since nothing can be moved over a mount; a file right in a tmpfs,
// which Docker does not see; a path through a link that belongs neither to root nor to the owner of
// the file; and a file of a user other than root, if a third user can change its folder or one above
// it. A folder below a tmpfs is host.ErrNotFound.
//
// With seen, the file is read again when the new text is ready beside it, and the next thing we ask
// Docker for is the move. What somebody writes between the two, usually for some tens of milliseconds,
// is lost. A new file gets its name by ln -T instead, which fails if the name is taken, so there
// nothing is lost. Where that fails for another reason, as on a file system without hard links, we
// look and move too. Owner and mode are those the file had when we began.
//
// If Docker or the container hangs for more than 5 seconds during the move, or something kills the
// command, the error does not say which file is there: it can be the new one. If the container, Docker
// or this program stops in the middle, "<name>.csm-<random>" can stay beside the file, as an empty
// folder, an empty file or with the new text.
//
// What is left: Docker and the container look a path up again for every step. If a user other than
// root may change the folder of a file that is new or root's, or a folder above it, that user can
// swap it for a link while we write. Then our text, as a file of root with the mode asked for, goes
// into the folder they chose, where it replaces any file of the same name or is a new one. Or they
// swap back before we clean up, and the text or an empty folder stays there as
// "<name>.csm-<random>". The link lets them choose the folder, but not the name or the text. They
// get no file of their own there, unless they swap in the very instant of the move. Only a folder
// that is root's alone, like all above it, rules this out. It can't happen to an existing file of a
// user: there we work with that user's rights, or as root where nobody else can change a folder. We
// take a group with the number of that user, and group 0, for theirs alone: many systems give each
// user such a group, and images made for OpenShift share their folders with group 0. We do not look
// who is in these groups, and do not see access lists (ACLs), which can let in more users.
func (c *Client) WriteFile(ctx context.Context, target, path string, data []byte, mode fs.FileMode, seen *host.Sum) error {
	if err := c.writeFile(ctx, target, path, data, mode, seen); err != nil {
		return fmt.Errorf("write %s in %s: %w", path, target, err)
	}
	return nil
}

func (c *Client) writeFile(ctx context.Context, target, p string, data []byte, mode fs.FileMode, seen *host.Sum) error {
	if len(data) > maxFile {
		return host.ErrTooLarge
	}
	b, err := c.findRunning(ctx, target)
	if err != nil {
		return err
	}
	to, missing, err := c.locate(ctx, b, p, seen)
	if err != nil {
		return err
	}
	head, err := c.newHead(ctx, b, to.path, mode, missing, seen)
	if err != nil {
		return err
	}
	if err := to.allowed(head.Uid); err != nil {
		return err
	}
	if slices.ContainsFunc(b.Mounts, func(m Mount) bool { return m.Destination == to.path || m.Destination == path.Clean(p) }) {
		return fmt.Errorf("%s is mounted as a single file, so it can't be replaced; mount its folder instead: %w", to.path, host.ErrNotAllowed)
	}
	// Most changes are old by now, and then nothing needs to appear in the folder.
	if err := c.unchanged(ctx, b, to.path, seen); err != nil {
		return err
	}
	if missing && mode.Perm() == 0 {
		return errors.New("a new file needs a mode")
	}
	w := &write{client: c, box: b, seen: seen, path: to.path, temp: to.path + ".csm-" + rand.Text(), owner: "0"}
	if head.Uid != 0 {
		w.owner = fmt.Sprintf("%d:%d", head.Uid, head.Gid)
	}
	head.Name, head.Size = path.Base(w.temp), int64(len(data))
	return w.run(ctx, head, data)
}

func (c *Client) findRunning(ctx context.Context, target string) (found, error) {
	b, err := c.find(ctx, target)
	if err == nil && (!b.State.Running || b.State.Paused) {
		err = errors.New("the container does not run")
	}
	return b, err
}

// locate says where the file is, or where a new one belongs.
func (c *Client) locate(ctx context.Context, b found, p string, seen *host.Sum) (to place, missing bool, err error) {
	to, err = c.follow(ctx, b, p)
	if !errors.Is(err, host.ErrNotFound) {
		return to, false, err
	}
	if to.link && seen != nil {
		return to, false, c.changed(ctx, b) // the name leads nowhere, but it is taken
	}
	if to.path == "" {
		return to, false, err
	}
	return to, true, nil
}

// newHead describes the new file. Owner and group, and the mode if none is given, come from the old one.
func (c *Client) newHead(ctx context.Context, b found, p string, mode fs.FileMode, missing bool, seen *host.Sum) (*tar.Header, error) {
	head := &tar.Header{Typeflag: tar.TypeReg, Mode: int64(mode.Perm()), ModTime: time.Now()}
	if missing {
		return head, nil
	}
	old, _, body, err := c.get(ctx, b, p)
	if errors.Is(err, host.ErrNotFound) { // it was there a moment ago
		if err := c.changed(ctx, b); seen != nil || !errors.Is(err, host.ErrChanged) {
			return nil, err
		}
		return nil, errors.New("the file went away while we looked at it")
	}
	if err != nil {
		return nil, err
	}
	_ = body.Close()
	if old.Typeflag != tar.TypeReg && seen != nil {
		return nil, host.ErrChanged
	}
	if old.Typeflag != tar.TypeReg {
		return nil, errors.New("not a file")
	}
	head.Uid, head.Gid = old.Uid, old.Gid
	if head.Mode == 0 {
		head.Mode = old.Mode & int64(fs.ModePerm)
	}
	return head, nil
}

// changed is the error when Docker finds no file where one was seen. Docker says the same when the
// container itself is gone. Then that is the error, because nobody changed the file.
func (c *Client) changed(ctx context.Context, b found) error {
	if _, err := c.inspect(ctx, b.ID); err != nil {
		return err
	}
	return host.ErrChanged
}

// unchanged returns host.ErrChanged if the file at p is not the one seen names.
func (c *Client) unchanged(ctx context.Context, b found, p string, seen *host.Sum) error {
	if seen == nil {
		return nil
	}
	isNew := *seen == host.Sum{}
	head, text, body, err := c.get(ctx, b, p)
	if errors.Is(err, host.ErrNotFound) {
		if isNew {
			return nil
		}
		return c.changed(ctx, b)
	}
	if err != nil {
		return err
	}
	defer func() { _ = body.Close() }()
	// A caller can't have seen more than ReadFile gives.
	if isNew || head.Typeflag != tar.TypeReg || head.Size > maxFile {
		return host.ErrChanged
	}
	sum := sha256.New()
	if _, err := io.Copy(sum, text); err != nil {
		return err
	}
	if host.Sum(sum.Sum(nil)) != *seen {
		return host.ErrChanged
	}
	return nil
}

// write is one WriteFile on its way.
type write struct {
	client     *Client
	box        found
	seen       *host.Sum // what must still be there, if the caller said so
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
	var err error
	if w.user, err = w.chooseUser(late); err != nil {
		return err
	}
	send := w.sendAsRoot
	if w.user != "0" {
		send = w.sendAsOwner
	}
	err = send(ctx, head, data)
	var notDurable error
	if err == nil {
		notDurable = w.syncFile(late)
		err = ctx.Err()
	}
	linked := false
	if err == nil {
		linked, err = w.intoPlace(ctx)
	}
	if err != nil && w.untouched {
		return err
	}
	if err != nil {
		return errors.Join(err, w.cleanUp(late))
	}
	if linked {
		// The new file is there, so a folder that now refuses us is no reason to call this a failure.
		notDurable = errors.Join(notDurable, w.cleanUp(late))
	}
	if notDurable == nil {
		notDurable = w.command(late, w.user, "sync", "--", path.Dir(w.path))
	}
	if notDurable != nil {
		return fmt.Errorf("%w: %w", host.ErrNotDurable, notDurable)
	}
	return nil
}

// intoPlace gives the new file its name, unless the old one changed. After a link the name beside it
// is still there too.
func (w *write) intoPlace(ctx context.Context) (linked bool, err error) {
	late := context.WithoutCancel(ctx)
	// -T: a folder that took the file's place must not swallow the new one.
	if w.seen != nil && *w.seen == (host.Sum{}) {
		err := w.command(late, w.user, "ln", "-T", "--", w.temp, w.path)
		// A code above 128 is a command that was killed, maybe after it had made the link. Then the name
		// would be taken by our own file, so we must not look and call that a change.
		if exit, failed := errors.AsType[*host.ExitError](err); !failed || exit.Code > 128 {
			return err == nil, w.refused("give the new file its name", err)
		}
		// The code does not say whether the name is taken or there are no links here, so we look.
	}
	if err := w.client.unchanged(ctx, w.box, w.path, w.seen); err != nil {
		return false, ended(ctx, err)
	}
	return false, w.refused("move the new file into place", w.command(late, w.user, "mv", "-T", "--", w.temp, w.path))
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
// root would be dangerous: who can swap the folder for a link to one of root's would then own a file
// there. So it is root only where nobody else can change a folder, and else the owner.
//
// The owner is no better off in a folder that a third user can change. That user could put a link
// where we are about to write, and make the owner's own rights overwrite another file of the owner.
// A private folder inside would not help, since it can be renamed away between two commands.
//
// Root without its special rights can't look into private folders, so then the owner looks. That
// user could fake the answer of a program they run, so it never makes root do the work.
func (w *write) chooseUser(ctx context.Context) (string, error) {
	if w.owner == "0" {
		return "0", nil
	}
	argv := []string{"stat", "-c", "%u %g %f", "--", "/"}
	for i, r := range w.path {
		if r == '/' && i > 0 {
			argv = append(argv, w.path[:i])
		}
	}
	folders := argv[4:]
	user, out := "0", &tail{}
	err := w.pipe(ctx, helperTime, user, nil, out, argv...)
	if _, failed := errors.AsType[*host.ExitError](err); failed {
		user, out = w.owner, &tail{}
		err = w.pipe(ctx, helperTime, user, nil, out, argv...)
	}
	if err != nil {
		return "", fmt.Errorf("check who may change the folder: %w", err)
	}
	lines := strings.Split(strings.TrimSpace(string(out.kept)), "\n")
	if len(lines) != len(folders) {
		return "", errors.New("check who may change the folder: stat gave no clear answer")
	}
	for i, line := range lines {
		rootOnly, err := w.safeFolder(line, i == len(lines)-1)
		if err != nil {
			return "", fmt.Errorf("folder %s %w", folders[i], err)
		}
		if !rootOnly {
			user = w.owner
		}
	}
	return user, nil
}

// safeFolder reads a line of stat about a folder on the way to the file, or the last one, which
// holds it. It returns an error when anybody but root and the owner of the file can change it.
func (w *write) safeFolder(line string, last bool) (rootOnly bool, err error) {
	var uid, gid, mode int
	if _, err := fmt.Sscanf(line, "%d %d %x", &uid, &gid, &mode); err != nil || mode&0xf000 != 0x4000 {
		return false, fmt.Errorf("changed while we looked: %w", host.ErrNotAllowed)
	}
	owner, _, _ := strings.Cut(w.owner, ":")
	writers := mode & 0o022
	if mode&0o1000 != 0 && !last {
		writers = 0 // as in /tmp: others can add names, but not replace the folder we go through
	}
	rootOnly = uid == 0 && writers == 0
	if gid == 0 || strconv.Itoa(gid) == owner {
		writers &^= 0o020 // by convention nobody else is in it, see WriteFile
	}
	if writers != 0 || uid != 0 && strconv.Itoa(uid) != owner {
		return false, fmt.Errorf("belongs to user %d and group %d with mode %o, so others than root and user %s can change it; take that right away first: %w",
			uid, gid, mode&0o7777, owner, host.ErrNotAllowed)
	}
	return rootOnly, nil
}
