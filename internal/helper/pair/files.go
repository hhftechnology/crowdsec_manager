package pair

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"syscall"

	"github.com/hhftechnology/crowdsec-manager/internal/helper/link"
)

const (
	keyFile   = "helper.key"   // the seed of our own key, on the manager and on a helper
	savedFile = "manager.json" // on a helper: who it is paired with
	maxSaved  = 64 << 10
)

// LoadKey reads the manager's key from its data folder. The error is fs.ErrNotExist if there is none yet.
func LoadKey(dir string) (ed25519.PrivateKey, error) { return loadKey(dir, ownerOf(dir)) }

// MakeKey reads the manager's key, and makes it first if there is none. Starts at the same time get the same key.
func MakeKey(dir string) (ed25519.PrivateKey, error) { return makeKey(dir, ownerOf(dir)) }

// ours accepts files of our own user and of root, who can change everything anyway.
func ours(uid uint32) bool { return uid == 0 || int64(uid) == int64(os.Geteuid()) }

// ownerOf also accepts files of the user who has the folder: root may type a command beside a server that runs
// as another user. A helper is stricter, because its folder is often made by hand.
func ownerOf(dir string) func(uid uint32) bool {
	return func(uid uint32) bool {
		info, err := os.Stat(dir)
		return ours(uid) || err == nil && owner(info) == uid
	}
}

func owner(info fs.FileInfo) uint32 { return info.Sys().(*syscall.Stat_t).Uid }

// checkFolder refuses a data folder where others can put files in the place of ours. A missing one is fine.
func checkFolder(dir string) error {
	info, err := os.Stat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("other people can change files in the data folder %s; if nobody did, run: chmod go-w %s", dir, dir)
	}
	return nil
}

func loadKey(dir string, trust func(uid uint32) bool) (ed25519.PrivateKey, error) {
	path := filepath.Join(dir, keyFile)
	seed, err := readPrivate(path, ed25519.SeedSize, trust)
	if err != nil {
		return nil, err
	}
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%s is damaged: a key has %d bytes; restore it, or remove it and pair again", path, ed25519.SeedSize)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func makeKey(dir string, trust func(uid uint32) bool) (ed25519.PrivateKey, error) {
	key, err := loadKey(dir, trust)
	if !errors.Is(err, fs.ErrNotExist) {
		return key, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("make the data folder: %w", err)
	}
	seed := make([]byte, ed25519.SeedSize)
	_, _ = rand.Read(seed) // never fails
	// A link is refused when the name is taken, so only one start wins, and its file is complete at once.
	if err := writePrivate(filepath.Join(dir, keyFile), seed, os.Link); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	return loadKey(dir, trust)
}

// Saved is what a helper remembers about its manager.
type Saved struct {
	Manager *url.URL          // can hold a login: never print or log it
	Key     ed25519.PublicKey // of the manager
	Code    [32]byte          // the hash of the code that was used
}

type savedText struct {
	Address string `json:"address"`
	Key     []byte `json:"key"`
	Code    []byte `json:"code"`
}

// Load reads what this helper remembers. The error is fs.ErrNotExist if it was never paired.
func Load(dir string) (Saved, error) {
	path := filepath.Join(dir, savedFile)
	text, err := readPrivate(path, maxSaved, ours)
	if err != nil {
		return Saved{}, err
	}
	var t savedText
	var s Saved
	err = json.Unmarshal(text, &t)
	if err == nil {
		s.Manager, err = link.ParseAddress(t.Address)
	}
	if err != nil || len(t.Key) != ed25519.PublicKeySize || len(t.Code) != len(s.Code) {
		// Without err, which can repeat a part of the text.
		return Saved{}, fmt.Errorf("%s is damaged; remove it, and pair again with a new code", path)
	}
	s.Key = t.Key
	copy(s.Code[:], t.Code)
	return s, nil
}

func (s Saved) save(dir string) error {
	text, err := json.Marshal(savedText{Address: s.Manager.String(), Key: s.Key, Code: s.Code[:]})
	if err != nil {
		return err
	}
	return writePrivate(filepath.Join(dir, savedFile), text, os.Rename)
}

// readPrivate reads a small file that nobody else may read or change. One byte above most shows that it is longer.
func readPrivate(path string, most int64, trust func(uid uint32) bool) ([]byte, error) {
	// Without waiting for somebody to write into a pipe, and without following a link to another file.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, syscall.ELOOP) {
		return nil, fmt.Errorf("%s is a link; put the file itself there", path)
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not an ordinary file", path)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("other people can read or change %s; if nobody did, run: chmod 600 %s", path, path)
	}
	if !trust(owner(info)) {
		return nil, fmt.Errorf("%s belongs to another user, who can change it; if that is right, run: chown %d %s", path, os.Geteuid(), path)
	}
	return io.ReadAll(io.LimitReader(f, most+1))
}

// writePrivate writes a whole file that only we can read, or nothing. put gives it its name: os.Rename replaces
// what is there, os.Link refuses to.
func writePrivate(path string, data []byte, put func(from, to string) error) (err error) {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*") // mode 0600
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }() // it is gone already after a rename
	_, err = f.Write(data)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := put(f.Name(), path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	// Some network disks cannot do this, and the file is complete already.
	_ = dir.Sync()
	return dir.Close()
}
