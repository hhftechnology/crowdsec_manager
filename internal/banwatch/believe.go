package banwatch

import "time"

const (
	// doubtFor is how long full answers have to be too short before we believe them, and doubtPause
	// how long we wait in between.
	doubtFor   = 10 * time.Minute
	doubtPause = time.Minute

	// A full answer is asked for now and then although the stream works: one that was too short but
	// was not noticed would leave bans out for ever. CrowdSec sends each only once.
	checkPause = 24 * time.Hour
)

// doubt remembers since when full answers have been too short.
//
// When CrowdSec can't read its own database, it ends its list early, but properly and with status
// 200. Taking that for the truth would remove bans that are in force.
type doubt struct {
	since   time.Time
	told    int64 // which bans of short lists were told, see sink.ids
	emptied bool  // a short list was believed, and no later one brought many bans back
}

// believe refuses an answer that is empty or less than half as long as what we hold, until answers
// have been like that for 10 minutes. Then it reports that this one was too short but is believed.
func (d *doubt) believe(bans, inForce int, now time.Time) (although bool, err error) {
	if (bans > 0 || inForce == 0) && 2*bans >= inForce {
		d.since = time.Time{}
		return false, nil
	}
	if d.since.IsZero() {
		d.since, d.told = now, 0
	}
	if now.Sub(d.since) < doubtFor {
		return false, errShort
	}
	d.since = time.Time{}
	return true, nil
}

// clear starts anew. Other trouble in between shows a CrowdSec that is not well, not one that has fewer bans.
func (d *doubt) clear() { d.since = time.Time{} }

// checks says when to ask for everything again. Zero means at the next chance.
type checks struct {
	next time.Time
	soon bool // the next but one comes after an hour
}

// had notes a full answer. After one that was only believed because it stayed short, we look again soon.
func (c *checks) had(at time.Time, although bool) {
	switch {
	case although:
		c.next, c.soon = at.Add(10*time.Minute), true
	case at.Before(c.next): // asked for after a failure, which changes nothing
	case c.soon:
		c.next, c.soon = at.Add(time.Hour), false
	default:
		c.next = at.Add(checkPause)
	}
}
