package local

import (
	"context"
	"crypto/rand"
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
	root, name, err := h.open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	// Opening a device can already do something, so look before.
	if err := regular(root.Lstat(name)); err != nil {
		return nil, err
	}
	// It can have been swapped since. Without O_NONBLOCK opening a pipe would wait for a writer.
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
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
// file keeps its owner and group. If only the last step fails, making the folder durable, the new file
// is already in place and the error says so.
func (h *Host) WriteFile(ctx context.Context, _, path string, data []byte, mode fs.FileMode) error {
	if err := h.write(ctx, path, data, mode); err != nil {
		return fmt.Errorf("write %s: %w", path, known(err))
	}
	return nil
}

func (h *Host) write(ctx context.Context, path string, data []byte, mode fs.FileMode) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	root, name, err := h.open(path)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	old, err := root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		old = nil
	} else if err := regular(old, err); err != nil {
		return err
	}
	dir, err := root.Open(filepath.Dir(name))
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()

	// The leading dot and the missing ending keep it out of patterns such as conf.d/*.conf.
	temp := filepath.Join(filepath.Dir(name), ".csm-"+rand.Text())
	f, err := root.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	err = errors.Join(fill(ctx, f, data, mode, old), f.Close())
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		err = root.Rename(temp, name)
	}
	if err != nil {
		return errors.Join(err, root.Remove(temp))
	}
	if err := dir.Sync(); err != nil {
		return fmt.Errorf("the new file is in place, but a power cut may undo it: %w", err)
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

// open finds the root that holds path and the name of the file in it, with all links followed.
// os.Root alone refuses every absolute link, also one that stays inside. It still guards each use of
// the name, so a link put there after we looked can't lead out. The caller closes the root.
func (h *Host) open(path string) (*os.Root, string, error) {
	for range maxLinks {
		root, name, err := h.inside(path)
		if err != nil {
			return nil, "", err
		}
		next, err := follow(root, name)
		if err == nil && next == "" {
			return root, name, nil
		}
		_ = root.Close()
		if err != nil {
			return nil, "", err
		}
		path = next
	}
	return nil, "", errors.New("too many links")
}

// inside opens the root that path is in.
func (h *Host) inside(path string) (*os.Root, string, error) {
	if !filepath.IsAbs(path) {
		return nil, "", fmt.Errorf("%w: not an absolute path", host.ErrNotAllowed)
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

// follow replaces the first link in name and returns the new absolute path, or "" if there is no link.
func follow(root *os.Root, name string) (string, error) {
	parts := strings.Split(name, "/")
	for i := range parts {
		at := filepath.Join(parts[:i+1]...)
		info, err := root.Lstat(at)
		if errors.Is(err, fs.ErrNotExist) && i == len(parts)-1 {
			return "", nil // a new file
		}
		if err != nil {
			return "", err
		}
		if info.Mode()&fs.ModeSymlink == 0 {
			continue
		}
		to, err := root.Readlink(at)
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(to) {
			dir, err := filepath.EvalSymlinks(root.Name())
			if err != nil {
				return "", err
			}
			to = filepath.Join(dir, filepath.Dir(at), to)
		}
		return filepath.Join(append([]string{to}, parts[i+1:]...)...), nil
	}
	return "", nil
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
