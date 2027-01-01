package banwatch

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// What happens when CrowdSec refuses the key depends on whether it still has it.
func TestRefusedKeyIsReplacedOnceWhenItIsGone(t *testing.T) {
	for _, tt := range []struct {
		name    string
		gone    bool
		err     error
		refused []int // the answers, counted from 1, that are 403
		looks   int
		want    []State
	}{
		{"set up again", true, nil, []int{2}, 1, []State{StateFull, StateFollowing}},
		{"still there", false, nil, []int{2}, 1, []State{StateFull, StateFollowing, StateStopped}},
		{"nobody knows", false, errors.New("cscli does not run"), []int{2}, 1, []State{StateFull, StateFollowing, StateStopped}},
		{"new key refused too", true, nil, []int{2, 3}, 1, []State{StateFull, StateFollowing, StateStopped}},
		{"again within the hour", true, nil, []int{2, 100}, 1, []State{StateFull, StateFollowing, StateStopped}},
		{"again much later", true, nil, []int{2, 200}, 2, []State{StateFull, StateFollowing}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := &lapi{answer: func(n int, r *http.Request) (*http.Response, error) {
					if slices.Contains(tt.refused, n) {
						return status(http.StatusForbidden), nil
					}
					if r.URL.Query().Get("startup") == "true" {
						return answer(bans(t, many(1, 3))), nil
					}
					return answer(idle), nil
				}}
				f := newFixture(t, openStore(t), "harbor", l)
				looks := 0
				f.w.KeyGone = func(context.Context) (bool, error) {
					looks++
					if tt.gone {
						f.w.Reset()
					}
					return tt.gone, tt.err
				}
				f.start()
				f.sleep(3 * time.Hour)
				f.wantStates(tt.want...)
				if looks != tt.looks {
					t.Errorf("looked %d times, want %d", looks, tt.looks)
				}
				if tt.gone && (len(l.asked) < 3 || l.asked[2] != "full") {
					t.Errorf("went on with %v", l.asked[:min(3, len(l.asked))])
				}
				if stopped := f.last().State == StateStopped; stopped != strings.Contains(f.last().Problem, "refuses the key") {
					t.Errorf("told %+v", f.last())
				}
				if tt.err != nil && !strings.Contains(f.logs.String(), "cscli does not run") {
					t.Errorf("log: %s", f.logs.String())
				}
				f.banned(true, "198.18.0.1")
			})
		})
	}
}
