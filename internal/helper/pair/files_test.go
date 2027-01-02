package pair

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
)

func TestKeyIsMadeOnce(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "data")
	if _, err := LoadKey(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("before: %v", err)
	}
	keys := make([]ed25519.PrivateKey, 20)
	var wg sync.WaitGroup
	for i := range keys {
		wg.Go(func() {
			var err error
			if keys[i], err = MakeKey(dir); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	kept, err := LoadKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range keys {
		if !k.Equal(kept) {
			t.Fatal("two starts at once got different keys")
		}
	}
	info, err := os.Stat(filepath.Join(dir, "helper.key"))
	if err != nil || info.Mode() != 0o600 {
		t.Errorf("mode %v, %v", info.Mode(), err)
	}
	if left, err := os.ReadDir(dir); err != nil || len(left) != 1 {
		t.Errorf("%d files are left, %v", len(left), err)
	}
}

func TestKeyFileReadableByOthers(t *testing.T) {
	t.Parallel()
	for _, mode := range []fs.FileMode{0o640, 0o604, 0o620, 0o602} {
		dir := t.TempDir()
		if _, err := MakeKey(dir); err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(dir, "helper.key")
		if err := os.Chmod(file, mode); err != nil {
			t.Fatal(err)
		}
		for what, load := range map[string]func(string) (ed25519.PrivateKey, error){"load": LoadKey, "make": MakeKey} {
			if _, err := load(dir); err == nil || !strings.Contains(err.Error(), "chmod 600 "+file) {
				t.Errorf("%s with mode %v: %v", what, mode, err)
			}
		}
	}
}

func TestStrangeKeyFiles(t *testing.T) {
	t.Parallel()
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, bytes.Repeat([]byte{1}, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, make := range map[string]func(file string) error{
		"a folder": func(f string) error { return os.Mkdir(f, 0o700) },
		"a link":   func(f string) error { return os.Symlink(target, f) },
		"a pipe":   func(f string) error { return syscall.Mkfifo(f, 0o600) }, // opening it must not wait for a writer
		"empty":    func(f string) error { return os.WriteFile(f, nil, 0o600) },
		"short":    func(f string) error { return os.WriteFile(f, make([]byte, 31), 0o600) },
		"long":     func(f string) error { return os.WriteFile(f, make([]byte, 64), 0o600) },
	} {
		dir := t.TempDir()
		file := filepath.Join(dir, "helper.key")
		if err := make(file); err != nil {
			t.Fatal(err)
		}
		if _, err := MakeKey(dir); err == nil || !strings.Contains(err.Error(), file) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestStartPairsOnce(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	dir := t.TempDir()
	first := s.code(t, "cabin")
	if paired, err := Start(t.Context(), dir, s.url, first); err != nil || !paired {
		t.Fatalf("the first start: %t, %v", paired, err)
	}
	saved, err := Load(dir)
	if err != nil || !saved.Key.Equal(s.key.Public()) || saved.Manager.String() != s.url.String() || saved.Code != sha256.Sum256(first.Secret[:]) {
		t.Errorf("saved %v, %v", saved.Key, err)
	}
	if info, err := os.Stat(filepath.Join(dir, "manager.json")); err != nil || info.Mode() != 0o600 {
		t.Errorf("mode %v, %v", info.Mode(), err)
	}
	// A container starts again with the same command. Nobody answers here, so nothing is asked either.
	moved := parse(t, "http://me:hunter2@127.0.0.1:1/csm")
	if paired, err := Start(t.Context(), dir, moved, first); err != nil || paired {
		t.Errorf("the second start: %t, %v", paired, err)
	}
	if saved, err := Load(dir); err != nil || saved.Manager.String() != moved.String() {
		t.Errorf("the new address was not kept: %v", err)
	}
	second := s.code(t, "barn")
	if paired, err := Start(t.Context(), dir, s.url, second); err != nil || !paired {
		t.Errorf("with another code: %t, %v", paired, err)
	}
	if all := s.helpers(t); len(all) != 1 || all[0].Name != "barn" {
		t.Errorf("the manager knows %+v", all)
	}
	if left, err := os.ReadDir(dir); err != nil || len(left) != 2 {
		t.Errorf("%d files are left, %v", len(left), err)
	}
}

func TestStartFails(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	dir := t.TempDir()
	s.code(t, "cabin")
	if _, err := Start(t.Context(), dir, s.url, s.wrong(1)); !errors.Is(err, ErrUnknownCode) {
		t.Errorf("an unknown code: %v", err)
	}
	if _, err := Load(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("it saved something: %v", err)
	}
	file := filepath.Join(dir, "manager.json")
	for name, text := range map[string]string{
		"no JSON": "{", "no address": `{"key":"` + strings.Repeat("A", 43) + `=","code":"` + strings.Repeat("A", 43) + `="}`,
		"short key": `{"address":"http://me:hunter2@a","key":"AAAA","code":"` + strings.Repeat("A", 43) + `="}`,
	} {
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Start(t.Context(), dir, s.url, s.code(t, "cabin")); err == nil || !strings.Contains(err.Error(), file) || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := os.Chmod(file, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Errorf("readable by others: %v", err)
	}
	blocked := filepath.Join(file, "data") // below a file, so no folder can be made
	if _, err := Start(t.Context(), blocked, s.url, s.wrong(1)); err == nil {
		t.Error("a data folder that cannot be made")
	}
}

// Saving after a good pairing can still fail, for example on a full disk.
func TestStartCannotSave(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	dir := filepath.Join(t.TempDir(), "data")
	s.logs.mu.Lock()
	s.logs.at = func(line string) { // the manager is done, the helper has not saved yet
		if strings.Contains(line, "helper paired") {
			if err := os.Mkdir(filepath.Join(dir, "manager.json"), 0o700); err != nil {
				t.Error(err)
			}
		}
	}
	s.logs.mu.Unlock()
	if paired, err := Start(t.Context(), dir, s.url, s.code(t, "cabin")); err == nil || paired {
		t.Errorf("paired %t, %v", paired, err)
	}
}

// Who reads while it is replaced sees the old file or the new one, never a half.
func TestSavingReplacesTheWholeFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	save := func(address string) {
		t.Helper()
		if err := (Saved{Manager: parse(t, address), Key: make([]byte, 32)}).save(dir); err != nil {
			t.Fatal(err)
		}
	}
	save("http://old")
	old, err := os.Open(filepath.Join(dir, "manager.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = old.Close() }()
	save("http://new")
	if text, err := io.ReadAll(old); err != nil || !strings.Contains(string(text), "http://old") {
		t.Errorf("the old file changed: %q, %v", text, err)
	}
	if saved, err := Load(dir); err != nil || saved.Manager.String() != "http://new" {
		t.Errorf("after saving: %v, %v", saved.Manager, err)
	}
}

func TestFolderThatOthersCanChange(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	c := s.code(t, "cabin")
	for _, mode := range []fs.FileMode{0o770, 0o707, 0o720, 0o702} {
		dir := t.TempDir()
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := Start(t.Context(), dir, s.url, c); err == nil || !strings.Contains(err.Error(), "chmod go-w "+dir) {
			t.Errorf("mode %v: %v", mode, err)
		}
		if left, err := os.ReadDir(dir); err != nil || len(left) != 0 {
			t.Errorf("mode %v: left %v, %v", mode, left, err)
		}
	}
}

func TestFilesOfAnotherUser(t *testing.T) {
	t.Parallel()
	me := uint32(os.Geteuid())
	if !ours(me) || !ours(0) || ours(me+1) {
		t.Error("only our own user and root count as ours")
	}
	dir := t.TempDir()
	if _, err := MakeKey(dir); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "helper.key")
	nobody := func(uint32) bool { return false }
	if _, err := loadKey(dir, nobody); err == nil || !strings.Contains(err.Error(), file) || !strings.Contains(err.Error(), "another user") {
		t.Errorf("the key: %v", err)
	}
	if os.Geteuid() != 0 {
		return // only root can give a file away, and so see that Start asks
	}
	const other = 65534
	if err := os.Chown(file, other, other); err != nil {
		t.Fatal(err)
	}
	s := newSite(t)
	if _, err := Start(t.Context(), dir, s.url, s.code(t, "cabin")); err == nil || !strings.Contains(err.Error(), "another user") {
		t.Errorf("a helper with a planted key: %v", err)
	}
	if _, err := LoadKey(dir); err == nil {
		t.Error("a key of somebody who does not even have the folder")
	}
	if err := os.Chown(dir, other, other); err != nil { // the server runs as that user, and root types a command
		t.Fatal(err)
	}
	if _, err := LoadKey(dir); err != nil {
		t.Errorf("root beside the server of another user: %v", err)
	}
	if _, err := Start(t.Context(), dir, s.url, s.code(t, "cabin")); err == nil || !strings.Contains(err.Error(), "another user") {
		t.Errorf("a helper in the folder of another user: %v", err)
	}
	there := t.TempDir()
	if err := (Saved{Manager: s.url, Key: make([]byte, 32)}).save(there); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{there, filepath.Join(there, "manager.json")} {
		if err := os.Chown(path, other, other); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Load(there); err == nil || !strings.Contains(err.Error(), "another user") {
		t.Errorf("a planted manager.json: %v", err)
	}
}
