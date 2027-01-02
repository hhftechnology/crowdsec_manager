package httpapi

import (
	"runtime/debug"
	"testing"
	"time"
)

func TestReadBuild(t *testing.T) {
	info := &debug.BuildInfo{Main: debug.Module{Version: "v3.0.1"}, Settings: []debug.BuildSetting{
		{Key: "vcs.revision", Value: "618e5f1"}, {Key: "vcs.time", Value: "2027-01-02T04:05:06Z"},
	}}
	for name, tc := range map[string]struct {
		override string
		info     *debug.BuildInfo
		want     Build
	}{
		"release build": {"3.0.0", info, Build{"3.0.0", "618e5f1", time.Date(2027, 1, 2, 4, 5, 6, 0, time.UTC)}},
		"go install":    {"", info, Build{"v3.0.1", "618e5f1", time.Date(2027, 1, 2, 4, 5, 6, 0, time.UTC)}},
		"no build info": {"", nil, Build{"(devel)", "unknown", time.Time{}}},
		"bad time": {"", &debug.BuildInfo{Settings: []debug.BuildSetting{{Key: "vcs.time", Value: "yesterday"}}},
			Build{"(devel)", "unknown", time.Time{}}},
	} {
		if got := ReadBuild(tc.override, tc.info); got != tc.want {
			t.Errorf("%s: %+v", name, got)
		}
	}
}
