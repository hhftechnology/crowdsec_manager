//go:build proxies

package proxylab

import (
	"context"
	"encoding/csv"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/moby/moby/client"
	"github.com/testcontainers/testcontainers-go"

	"github.com/hhftechnology/crowdsec-manager/test/containers/images"
)

// A proxy with a bouncer passes, with every supported CrowdSec.
func TestLabWithBouncerRefusesTheBan(t *testing.T) {
	for _, crowdsec := range images.CrowdSec() {
		t.Run(images.Tag(crowdsec), func(t *testing.T) {
			l := Start(t, fakeBouncer(t), crowdsec)
			l.Conformance(t, connectFakeBouncer(t))
		})
	}
}

// This proves the test can fail: with no bouncer, the ban goes through.
func TestLabWithoutBouncerLetsTheBanThrough(t *testing.T) {
	l := Start(t, plainNginx(t), images.CrowdSec()[0])
	err := l.conformance(t.Context(), nil)
	if err == nil || !strings.Contains(err.Error(), "the ban is not refused") {
		t.Fatalf("Conformance of a proxy with no bouncer: %v, want the ban not refused", err)
	}
}

// A proxy that was never connected does not pass either.
func TestLabUnconnectedBouncerLetsTheBanThrough(t *testing.T) {
	l := Start(t, fakeBouncer(t), images.CrowdSec()[0])
	err := l.conformance(t.Context(), nil)
	if err == nil || !strings.Contains(err.Error(), "the ban is not refused") {
		t.Fatalf("Conformance without connecting: %v, want the ban not refused", err)
	}
}

// The ban hits the visitor alone, and the lab takes it back when it is not refused.
func TestLabBansOnlyTheVisitor(t *testing.T) {
	l := Start(t, plainNginx(t), images.CrowdSec()[0])
	if err := l.conformance(t.Context(), nil); err == nil {
		t.Fatal("Conformance of a proxy with no bouncer passed")
	}
	if got := banned(t, l); len(got) != 0 {
		t.Fatalf("bans left after Conformance: %v", got)
	}
	l.Cscli(t, "decisions", "add", "--ip="+l.ClientIP, "--duration=1m", "--reason=proxylab")
	if got := banned(t, l); !slices.Equal(got, []string{"Ip:" + l.ClientIP}) {
		t.Fatalf("banned = %v, want only the visitor %s", got, l.ClientIP)
	}
}

// banned lists what CrowdSec bans, as "Ip:192.0.2.1".
func banned(t *testing.T, l *Lab) []string {
	t.Helper()
	list := l.Cscli(t, "decisions", "list", "--output=raw")
	rows, err := csv.NewReader(strings.NewReader(list)).ReadAll()
	if err != nil {
		t.Fatalf("decisions list is not CSV: %v\n%s", err, list)
	}
	if len(rows) == 0 {
		return nil
	}
	column := slices.Index(rows[0], "ip")
	if column < 0 {
		t.Fatalf("decisions list has no column ip: %v", rows[0])
	}
	var got []string
	for _, row := range rows[1:] {
		got = append(got, row[column])
	}
	return got
}

func TestLabRequestSendsHostAndHeaders(t *testing.T) {
	l := Start(t, plainNginx(t), images.CrowdSec()[0])
	if got := l.Request(t, "site.example", "/", http.Header{"X-Lab": {"1"}}); got != http.StatusOK {
		t.Fatalf("request = %d, want 200", got)
	}
	if got := l.Request(t, "", "/no-such-page", nil); got != http.StatusNotFound {
		t.Fatalf("request of a missing page = %d, want the backend's 404", got)
	}
	if _, err := l.request(t.Context(), "", "no-slash", nil); err == nil {
		t.Fatal("a path without a slash has no error")
	}
}

func TestLabCleansUp(t *testing.T) {
	var id string
	t.Run("lab", func(t *testing.T) {
		l := Start(t, plainNginx(t), images.CrowdSec()[0])
		id = l.ID
		if containers, networks := left(t, id); containers != 4 || networks != 1 {
			t.Fatalf("running lab: %d containers and %d networks, want 4 and 1", containers, networks)
		}
	})
	if containers, networks := left(t, id); containers != 0 || networks != 0 {
		t.Fatalf("after the test: %d containers and %d networks left, want none", containers, networks)
	}
}

// left counts what Docker still has of the lab id, stopped containers included.
func left(t *testing.T, id string) (containers, networks int) {
	t.Helper()
	ctx := context.Background()
	docker, err := testcontainers.NewDockerClientWithOpts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = docker.Close() }()
	filter := client.Filters{}.Add("label", Label+"="+id)
	c, err := docker.ContainerList(ctx, client.ContainerListOptions{All: true, Filters: filter})
	if err != nil {
		t.Fatal(err)
	}
	n, err := docker.NetworkList(ctx, client.NetworkListOptions{Filters: filter})
	if err != nil {
		t.Fatal(err)
	}
	return len(c.Items), len(n.Items)
}

// A failed test shows what the proxy and CrowdSec wrote.
func TestLabShowsTheLogs(t *testing.T) {
	l := Start(t, plainNginx(t), images.CrowdSec()[0])
	got := l.lastLines(t.Context())
	for _, want := range []string{"last lines of plain Nginx:", "start worker process", "last lines of CrowdSec:"} {
		if !strings.Contains(got, want) {
			t.Errorf("logs have no %q:\n%s", want, got)
		}
	}
}
