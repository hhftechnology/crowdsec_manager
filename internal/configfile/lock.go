package configfile

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
)

// Editors gives each site its own Editor, so that one site never waits for another.
type Editors struct {
	folder string
	mu     sync.Mutex
	sites  map[string]*Editor
}

// Editor changes the files of one site, one change at a time.
type Editor struct {
	folder string
	lock   lock
}

// NewEditors keeps the backups of each site in a folder below folder, which is <data>/files.
func NewEditors(folder string) *Editors {
	return &Editors{folder: folder, sites: map[string]*Editor{}}
}

// Site returns the one Editor of a site. The slug becomes the name of a folder, so it has 1 to 63
// small letters, digits and hyphens. Ask only for sites that exist, because an Editor is never dropped.
func (e *Editors) Site(slug string) (*Editor, error) {
	if slug == "" || len(slug) > 63 || strings.Trim(slug, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
		return nil, fmt.Errorf("site %q can't be the name of a folder", slug)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.sites[slug] == nil {
		e.sites[slug] = &Editor{folder: filepath.Join(e.folder, slug), lock: make(lock, 1)}
	}
	return e.sites[slug], nil
}

// lock is a mutex whose waiting ends with ctx.
type lock chan struct{}

func (l lock) take(ctx context.Context) error {
	select {
	case l <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l lock) give() { <-l }
