package banwatch

import (
	"errors"
	"fmt"
	"io"
	"net"

	"github.com/hhftechnology/crowdsec-manager/internal/crowdsec"
	"github.com/hhftechnology/crowdsec-manager/internal/store"
)

var (
	errSilent        = errors.New("CrowdSec went silent: nothing arrived for 60 seconds")
	errTooLong       = errors.New("CrowdSec's answer did not end within 10 minutes")
	errUnfinished    = errors.New("CrowdSec's answer ended without being complete")
	errNotEverything = errors.New("CrowdSec sent only changes where all bans were needed")
	errShort         = errors.New("CrowdSec's list holds far fewer bans than before; asking again before removing any")
)

const (
	problemRefused = "CrowdSec refuses the key of CrowdSec Manager, so bans are no longer updated. " +
		"Either CrowdSec was set up again, or a second CrowdSec Manager uses the same CrowdSec. " +
		"Stop the second one if there is one, then restart this CrowdSec Manager: it makes itself a new key."
	problemFallback = "CrowdSec's API can't be reached, so bans are read with cscli. " +
		"Removed bans can show for up to 2 hours. Check that CSM_CROWDSEC_URL is right and that CrowdSec Manager is in the same Docker network."
)

// storeError is a failure of our own database.
type storeError struct{ err error }

func (e *storeError) Error() string { return "the bans could not be stored: " + e.err.Error() }
func (e *storeError) Unwrap() error { return e.err }

func tooManyChanges(err error) bool { return errors.Is(err, store.ErrTooManyChanges) }

// refused reports that CrowdSec does not take our key. Asking on would look like an attack to it.
func refused(err error) bool {
	e, ok := errors.AsType[*crowdsec.StatusError](err)
	return ok && e.Permanent()
}

// network reports that the answer did not arrive, or not all of it. Only then can cscli do better.
// Any status, also 429 and 5xx, means CrowdSec was reached: cscli asks the same server, and would
// only add to its load.
func network(err error) bool {
	if _, ours := errors.AsType[*storeError](err); ours {
		return false // such as a full disk
	}
	if _, command := errors.AsType[*crowdsec.CommandError](err); command {
		return false // making a key failed, and then no other command will do better
	}
	_, isNet := errors.AsType[net.Error](err)
	return isNet || errors.Is(err, errSilent) || errors.Is(err, errTooLong) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

// explain says what is wrong in words for the person who runs the server. The same trouble always
// gives the same text, so that it is told once: ports of our own side change with each try.
func explain(err error) string {
	_, command := errors.AsType[*crowdsec.CommandError](err)
	status, answered := errors.AsType[*crowdsec.StatusError](err)
	_, ours := errors.AsType[*storeError](err)
	switch op, isOp := errors.AsType[*net.OpError](err); {
	case refused(err):
		return problemRefused
	case answered && status.Code == 429:
		return "CrowdSec is asked too often (answer 429). Trying again more slowly."
	case answered && status.Code >= 500:
		return fmt.Sprintf("CrowdSec has a problem of its own (answer %d). Its log says more. Trying again.", status.Code)
	case answered:
		return fmt.Sprintf("This does not look like CrowdSec's API (answer %d). Check CSM_CROWDSEC_URL.", status.Code)
	case ours, command, errors.Is(err, errSilent), errors.Is(err, errTooLong):
		return err.Error()
	case isOp:
		return fmt.Sprintf("CrowdSec can't be reached: %s: %v", op.Op, op.Err)
	case network(err):
		return "CrowdSec can't be reached or its answer was cut off: " + err.Error()
	}
	return err.Error()
}
