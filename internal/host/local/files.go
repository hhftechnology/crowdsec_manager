package local

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

const (
	maxFile  = 4 << 20
	maxLinks = 40 // as many as Linux follows
	chunk    = 64 << 10
)

// ReadFile reads a regular file of at most 4 MB inside the roots.
func (h *Host) ReadFile(ctx context.Context, _, path string) ([]byte, error) {
	data, err := h.read(ctx, path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, known(err))
	}
	return data, nil
}

func (h *Host) read(ctx context.Context, path string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	folder, name, _, err := h.open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = folder.Close() }()
	return readIn(folder, name)
}

func readIn(folder *os.Root, name string) ([]byte, error) {
	// Opening a device can already do something, so look before.
	if err := regular(folder.Lstat(name)); err != nil {
		return nil, err
	}
	// It can have been swapped since. Without O_NONBLOCK opening a pipe would wait for a writer.
	f, err := folder.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if err := regular(f.Stat()); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFile {
		return nil, host.ErrTooLarge
	}
	return data, nil
}

// WriteFile replaces a file inside the roots, or makes a new one in a folder that exists. An existing
// file keeps its owner and group.
//
// With seen, the file is read again when the new one is ready beside it, and then the new one is moved
// over it at once. What somebody writes in that instant is lost. A new file gets its name by a hard
// link, which fails if the name is taken, so there nothing is lost. On a file system without hard
// links we look and move too. Owner and mode are those the file had when we began.
func (h *Host) WriteFile(ctx context.Context, _, path string, data []byte, mode fs.FileMode, seen *host.Sum) error {
	if err := h.write(ctx, path, data, mode, seen); err != nil {
		return fmt.Errorf("write %s: %w", path, known(err))
	}
	return nil
}

func (h *Host) write(ctx context.Context, path string, data []byte, mode fs.FileMode, seen *host.Sum) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(data) > maxFile {
		return host.ErrTooLarge
	}
	folder, name, link, err := h.open(path)
	if seen != nil && link && errors.Is(known(err), host.ErrNotFound) {
		return host.ErrChanged // the name leads nowhere, but it is taken
	}
	if err != nil {
		return err
	}
	defer func() { _ = folder.Close() }()

	// Most changes are old by now, and then nothing needs to appear in the folder.
	if err := unchanged(folder, name, seen); err != nil {
		return err
	}
	old, err := folder.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) && seen != nil && link {
		return host.ErrChanged
	}
	if errors.Is(err, fs.ErrNotExist) {
		old = nil
	} else if err := regular(old, err); err != nil {
		return err
	}
	if mode = mode.Perm(); mode == 0 {
		if old == nil {
			return errors.New("a new file needs a mode")
		}
		mode = old.Mode().Perm()
	}
	return replace(ctx, folder, name, data, mode, old, seen)
}

// replace writes the new file beside the old one and then gives it its name.
func replace(ctx context.Context, folder *os.Root, name string, data []byte, mode fs.FileMode, old fs.FileInfo, seen *host.Sum) error {
	dir, err := folder.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()

	// The leading dot and the missing ending keep it out of patterns such as conf.d/*.conf.
	temp := ".csm-" + rand.Text()
	f, err := folder.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	err = errors.Join(fill(ctx, f, data, mode, old), f.Close())
	if err == nil {
		err = ctx.Err()
	}
	linked := false
	if err == nil {
		linked, err = intoPlace(folder, temp, name, seen)
	}
	if err != nil {
		if gone := folder.Remove(temp); !errors.Is(gone, fs.ErrNotExist) {
			err = errors.Join(err, gone)
		}
		return err
	}
	if linked {
		// The new file is there, so a folder that now refuses us is no reason to call this a failure.
		if err := dropName(folder, temp); err != nil {
			return err
		}
	}
	return syncFolder(dir)
}

// dropName removes the name a file had before its link.
func dropName(folder *os.Root, temp string) error {
	if err := folder.Remove(temp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: %w", host.ErrNotDurable, err)
	}
	return nil
}

// intoPlace gives the new file its name, unless the old one changed. After a link the name temp is
// still there too.
func intoPlace(folder *os.Root, temp, name string, seen *host.Sum) (linked bool, err error) {
	if seen != nil && *seen == (host.Sum{}) {
		err := folder.Link(temp, name)
		if err == nil {
			return true, nil
		}
		if errors.Is(err, fs.ErrExist) {
			return false, host.ErrChanged
		}
		// Some file systems have no links.
	}
	if err := unchanged(folder, name, seen); err != nil {
		return false, err
	}
	return false, folder.Rename(temp, name)
}

// unchanged returns host.ErrChanged if the file is not the one seen names.
func unchanged(folder *os.Root, name string, seen *host.Sum) error {
	if seen == nil {
		return nil
	}
	if *seen == (host.Sum{}) {
		_, err := folder.Lstat(name)
		if err == nil {
			return host.ErrChanged
		}
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	data, err := readIn(folder, name)
	// The last two: a caller can't have seen anything that ReadFile refuses.
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, host.ErrTooLarge) || errors.Is(err, host.ErrNotAllowed) {
		return host.ErrChanged
	}
	if err != nil {
		return err
	}
	if host.Sum(sha256.Sum256(data)) != *seen {
		return host.ErrChanged
	}
	return nil
}

// syncFolder makes the new name in dir survive a power cut.
func syncFolder(dir *os.File) error {
	if err := dir.Sync(); err != nil {
		return fmt.Errorf("%w: %w", host.ErrNotDurable, err)
	}
	return nil
}

// fill makes f ready to take the place of old.
func fill(ctx context.Context, f *os.File, data []byte, mode fs.FileMode, old fs.FileInfo) error {
	for part := range slices.Chunk(data, chunk) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := f.Write(part); err != nil {
			return err
		}
	}
	if old != nil {
		if owner, ok := old.Sys().(*syscall.Stat_t); ok {
			if err := f.Chown(int(owner.Uid), int(owner.Gid)); err != nil {
				return err
			}
		}
	}
	// After the owner, because changing that clears some bits. Set here, a umask has no say.
	if err := f.Chmod(mode); err != nil {
		return err
	}
	return f.Sync()
}

// open opens the folder of path and returns it with the name of the file in it, all links followed.
// os.Root alone refuses every absolute link, also one that stays inside. It still opens the folder, so
// a link put there after we looked can't lead out. From then on everything happens in that one folder:
// a user who owns it could otherwise swap it between two steps and get a file of someone else.
// The caller closes the folder. link says that path itself is a link, also when there is an error.
func (h *Host) open(path string) (folder *os.Root, name string, link bool, err error) {
	for range maxLinks {
		root, name, err := h.inside(path)
		if err != nil {
			return nil, "", link, err
		}
		next, last, err := follow(root, name)
		link = link || last
		if err == nil && next == "" {
			// Without "/." a pipe swapped in for the folder would hold us for ever.
			folder, err := root.OpenRoot(filepath.Dir(name) + "/.")
			_ = root.Close()
			return folder, filepath.Base(name), link, err
		}
		_ = root.Close()
		if err != nil {
			return nil, "", link, err
		}
		path = next
	}
	return nil, "", link, errors.New("too many links")
}

// inside opens the root that path is in.
func (h *Host) inside(path string) (*os.Root, string, error) {
	if !filepath.IsAbs(path) {
		return nil, "", fmt.Errorf("%w: not an absolute path", host.ErrNotAllowed)
	}
	if dotsAfterName(path) {
		return nil, "", fmt.Errorf("%w: .. after a folder", host.ErrNotAllowed)
	}
	for _, dir := range h.roots {
		if name, ok := below(dir, path); ok {
			root, err := os.OpenRoot(dir)
			return root, name, err
		}
	}
	// A root can itself be a link, and then links inside may use its real name.
	for _, dir := range h.roots {
		if dir, err := filepath.EvalSymlinks(dir); err == nil {
			if name, ok := below(dir, path); ok {
				root, err := os.OpenRoot(dir)
				return root, name, err
			}
		}
	}
	return nil, "", fmt.Errorf("%w: outside the allowed folders", host.ErrNotAllowed)
}

func below(dir, path string) (string, bool) {
	name, err := filepath.Rel(dir, path)
	return name, err == nil && filepath.IsLocal(name)
}

// dotsAfterName finds paths such as alias/../file. If alias is a link, the system goes up from where it
// points, and cutting the text goes up from alias, so we would take another file than was meant.
func dotsAfterName(path string) bool {
	named := false
	for part := range strings.SplitSeq(path, "/") {
		if part == ".." && named {
			return true
		}
		named = named || (part != "" && part != "." && part != "..")
	}
	return false
}

// follow replaces the first link in name and returns the new absolute path, or "" if there is no link.
// last says that the link is the whole of name, and not a folder on the way.
func follow(root *os.Root, name string) (next string, last bool, err error) {
	parts := strings.Split(name, "/")
	for i := range parts {
		at := filepath.Join(parts[:i+1]...)
		info, err := root.Lstat(at)
		if errors.Is(err, fs.ErrNotExist) && i == len(parts)-1 {
			return "", false, nil // a new file
		}
		if err != nil {
			return "", false, err
		}
		if info.Mode()&fs.ModeSymlink == 0 {
			continue
		}
		to, err := root.Readlink(at)
		if err != nil {
			return "", false, err
		}
		if dotsAfterName(to) {
			return "", false, fmt.Errorf("%w: a link with .. after a folder", host.ErrNotAllowed)
		}
		if !filepath.IsAbs(to) {
			dir, err := filepath.EvalSymlinks(root.Name())
			if err != nil {
				return "", false, err
			}
			to = filepath.Join(dir, filepath.Dir(at), to)
		}
		return filepath.Join(append([]string{to}, parts[i+1:]...)...), i == len(parts)-1, nil
	}
	return "", false, nil
}

func regular(info fs.FileInfo, err error) error {
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: not a regular file", host.ErrNotAllowed)
	}
	return nil
}

// known gives a missing file the error callers look for.
func known(err error) error {
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return host.ErrNotFound
	}
	return err
}
