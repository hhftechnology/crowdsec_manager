package docker

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/hhftechnology/crowdsec-manager/internal/host"
)

const (
	// helperTime is the limit for each command we run, because a container can make it hang.
	helperTime = 5 * time.Second
	// sendTime is the limit for the text itself, which can be 4 MB on a slow line.
	sendTime = time.Minute
	// finishTime is for what must still happen after the caller is gone.
	finishTime = 5 * time.Second
	cleanPause = 200 * time.Millisecond
)

// sendAsRoot puts the new text beside the file through Docker's upload, which never follows a link
// at the name itself. Commands of root could: everybody in the container can read the name we are
// about to use, and plant a link there. So root only makes and removes a folder, which follows none.
//
// That folder comes first, before any text is sent. It shows that we can change the place and clean
// up, and that Docker sees the same place as the container.
func (w *write) sendAsRoot(ctx context.Context, head *tar.Header, data []byte) error {
	late := context.WithoutCancel(ctx)
	if err := w.command(late, "0", "mkdir", "--", w.temp); err != nil {
		_, w.untouched = errors.AsType[*host.ExitError](err)
		return err
	}
	_, seen := w.client.isLink(ctx, w.box, w.temp)
	if err := w.command(late, "0", "rmdir", "--", w.temp); err != nil {
		return err
	}
	if errors.Is(seen, host.ErrNotFound) {
		// Docker would put the text in the folder below the tmpfs, where nobody can see or remove it.
		return fmt.Errorf("docker can't reach the folder, as on a tmpfs: %w", host.ErrNotAllowed)
	}
	if seen != nil {
		return seen
	}
	if err := ctx.Err(); err != nil {
		return err
	}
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
	sending, cancel := withGrace(ctx)
	defer cancel()
	err = w.client.call(sending, request{
		method: http.MethodPut, path: w.box.call("/archive"), query: url.Values{"path": {path.Dir(w.temp)}},
		body: packed.Bytes(), contentType: "application/x-tar",
	}, nil)
	return ended(ctx, err)
}

// sendAsOwner puts the new text beside the file with the rights of the file's owner alone. Docker's
// upload works as root, and in a folder that its owner can swap it would reach folders of root.
func (w *write) sendAsOwner(ctx context.Context, head *tar.Header, data []byte) error {
	late := context.WithoutCancel(ctx)
	_, group, _ := strings.Cut(w.owner, ":")
	for i, argv := range [][]string{
		{"touch", "--", w.temp},
		{"chgrp", "--", group, w.temp}, // some folders give their own group to new files
		{"chmod", "--", "600", w.temp}, // before the text is there to be read
	} {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := w.command(late, w.owner, argv...); err != nil {
			_, failed := errors.AsType[*host.ExitError](err)
			w.untouched = failed && i == 0
			return w.refused("make a file beside it", err)
		}
	}
	sending, cancel := withGrace(ctx)
	defer cancel()
	var back counter // tee repeats what it got, so we know that nothing was lost on the way
	err := w.pipe(sending, sendTime, w.owner, bytes.NewReader(data), &back, "tee", "--", w.temp)
	if err == nil && int(back) != len(data) {
		err = errors.New("the text did not arrive whole")
	}
	if err := ended(ctx, err); err != nil {
		return w.refused("write a file beside it", err)
	}
	return w.refused("set its mode", w.command(late, w.owner, "chmod", "--", strconv.FormatInt(head.Mode, 8), w.temp))
}

// ended puts the end of the caller's ctx before whatever came of it.
func ended(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

type counter int

func (c *counter) Write(p []byte) (int, error) {
	*c += counter(len(p))
	return len(p), nil
}

// refused explains a command that failed.
func (w *write) refused(what string, err error) error {
	if _, failed := errors.AsType[*host.ExitError](err); failed && w.user != "0" {
		return fmt.Errorf("%s as user %s, %w, the file and its folder should have the same owner: %w", what, w.user, host.ErrNotAllowed, err)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	return nil
}

// cleanUp removes what this write made, whose name nobody else uses. A folder is there if mkdir hung.
func (w *write) cleanUp(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, finishTime)
	defer cancel()
	for {
		err := w.command(ctx, w.user, "rm", "-f", "--", w.temp)
		if err == nil || w.command(ctx, w.user, "rmdir", "--", w.temp) == nil {
			return nil
		}
		pause := time.NewTimer(cleanPause)
		select {
		case <-pause.C:
		case <-ctx.Done():
			pause.Stop()
			return fmt.Errorf("clean up: %w", err)
		}
	}
}

// command runs one of our own commands.
func (w *write) command(ctx context.Context, user string, argv ...string) error {
	return w.pipe(ctx, helperTime, user, nil, nil, argv...)
}

func (w *write) pipe(ctx context.Context, limit time.Duration, user string, stdin io.Reader, stdout io.Writer, argv ...string) error {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	err := w.client.exec(ctx, w.box, user, argv, stdin, stdout, nil)
	if err != nil && ctx.Err() != nil {
		return fmt.Errorf("%s did not end in time", argv[0]) // our time, not that of the caller
	}
	if err != nil {
		return fmt.Errorf("%s: %w", argv[0], err)
	}
	return nil
}

// withGrace returns a context for sending the text. When ctx ends it goes on for a moment: Docker or
// tee could otherwise still make the file after we hung up, and after our cleanup.
func withGrace(ctx context.Context) (context.Context, context.CancelFunc) {
	late, cancel := context.WithTimeout(context.WithoutCancel(ctx), sendTime)
	stop := context.AfterFunc(ctx, func() {
		timer := time.NewTimer(finishTime)
		defer timer.Stop()
		select {
		case <-timer.C:
			cancel()
		case <-late.Done():
		}
	})
	return late, func() { stop(); cancel() }
}
