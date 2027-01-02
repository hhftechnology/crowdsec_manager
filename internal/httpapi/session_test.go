package httpapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/hhftechnology/crowdsec-manager/internal/auth"
	"github.com/hhftechnology/crowdsec-manager/internal/store"
)

const password = "a long enough password"

// manager is a real server with a real database, as a browser or a program sees it.
type manager struct {
	t     *testing.T
	url   string
	db    *store.DB
	code  string // the setup code in the log
	log   *bytes.Buffer
	setup *auth.Setup
}

func newManager(t *testing.T) *manager {
	t.Helper()
	db, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	var out bytes.Buffer
	log := slog.New(slog.NewTextHandler(&out, nil))
	setup, err := auth.NewSetup(t.Context(), db, log)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := auth.New(db, log, nil)
	if err != nil {
		t.Fatal(err)
	}
	acc := &Accounts{Auth: svc, Setup: setup}
	h, err := New(&Server{System: twoSites(), Accounts: acc}, acc.Who, log)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	m := regexp.MustCompile(`code=([A-Z2-7-]{23})`).FindStringSubmatch(out.String())
	if m == nil {
		t.Fatalf("no setup code in the log: %s", out.String())
	}
	return &manager{t: t, url: srv.URL, db: db, code: m[1], log: &out, setup: setup}
}

// browser keeps cookies and sends the page's own Origin, as the web app does.
type browser struct {
	m *manager
	c *http.Client
}

func (m *manager) browser() *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{m: m, c: &http.Client{Jar: jar}}
}

type answer struct {
	status int
	header http.Header
	body   string
}

func (b *browser) do(method, path string, body any) answer {
	b.m.t.Helper()
	var r io.Reader
	if body != nil {
		j, _ := json.Marshal(body)
		r = bytes.NewReader(j)
	}
	req, err := http.NewRequestWithContext(b.m.t.Context(), method, b.m.url+Prefix+path, r)
	if err != nil {
		b.m.t.Fatal(err)
	}
	req.Header.Set("Origin", b.m.url)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := b.c.Do(req)
	if err != nil {
		b.m.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	text, _ := io.ReadAll(res.Body)
	return answer{res.StatusCode, res.Header, string(text)}
}

func (b *browser) want(a answer, status int, in string) {
	b.m.t.Helper()
	if a.status != status || !strings.Contains(a.body, in) {
		b.m.t.Fatalf("%d %s, want %d with %s", a.status, a.body, status, in)
	}
	if strings.Contains(a.body, password) || strings.Contains(a.body, "argon2") {
		b.m.t.Fatalf("a secret in the answer: %s", a.body)
	}
}

type login struct {
	Code     string `json:"code,omitempty"`
	Name     string `json:"name"`
	Password string `json:"password"`
}

func TestFirstAdminToSignOut(t *testing.T) {
	m := newManager(t)
	b := m.browser()
	b.want(b.do("GET", "/setup", nil), 200, `"needed":true`)
	b.want(b.do("GET", "/me", nil), 401, `"sign_in"`)
	b.want(b.do("POST", "/setup", login{Code: "AAAAA-AAAAA-AAAAA-AAAAA", Name: "maya", Password: password}), 403, `"setup_code"`)
	b.want(b.do("POST", "/setup", login{Code: m.code, Name: "maya", Password: "too short"}), 422, `"invalid"`)

	a := b.do("POST", "/setup", login{Code: m.code, Name: "maya", Password: password})
	b.want(a, 201, `"role":"admin"`)
	c := a.header.Get("Set-Cookie")
	for _, part := range []string{"csm_session=", "HttpOnly", "SameSite=Strict", "Path=/"} {
		if !strings.Contains(c, part) {
			t.Errorf("the cookie %q lacks %s", c, part)
		}
	}
	if strings.Contains(c, "Secure") {
		t.Errorf("Secure over plain http on this machine: the browser would drop it: %q", c)
	}
	b.want(b.do("GET", "/me", nil), 200, `{"name":"maya","role":"admin"}`)
	b.want(b.do("GET", "/setup", nil), 200, `"needed":false`)
	b.want(b.do("POST", "/setup", login{Code: m.code, Name: "ben", Password: password}), 409, `"setup_done"`)

	b.want(b.do("DELETE", "/session", nil), 204, "")
	b.want(b.do("GET", "/me", nil), 401, `"sign_in"`)

	b.want(b.do("POST", "/session", login{Name: "MAYA", Password: password}), 204, "")
	b.want(b.do("GET", "/me", nil), 200, `"name":"maya"`)
	if strings.Contains(m.log.String(), password) {
		t.Fatal("the password is in the log")
	}
}

func TestSignInAnswers(t *testing.T) {
	m := newManager(t)
	b := m.browser()
	b.want(b.do("POST", "/setup", login{Code: m.code, Name: "maya", Password: password}), 201, "")
	other := m.browser()
	wrongName := other.do("POST", "/session", login{Name: "nobody", Password: password})
	wrongPassword := other.do("POST", "/session", login{Name: "maya", Password: "not the password"})
	other.want(wrongName, 401, `"sign_in_failed"`)
	if wrongName.body != wrongPassword.body || wrongName.status != wrongPassword.status {
		t.Fatalf("a wrong name and a wrong password differ: %s / %s", wrongName.body, wrongPassword.body)
	}
	other.want(other.do("POST", "/session", map[string]string{"name": "maya"}), 401, `"sign_in_failed"`)
	for range 2 {
		other.want(other.do("POST", "/session", login{Name: "maya", Password: "not the password"}), 401, `"sign_in_failed"`)
	}
	a := other.do("POST", "/session", login{Name: "maya", Password: password})
	other.want(a, 429, `"too_many_tries"`)
	if a.header.Get("Retry-After") == "" || a.header.Get("Set-Cookie") != "" {
		t.Fatalf("a wait without Retry-After, or with a session: %v", a.header)
	}
	// The admin's own browser, signed in before, still works.
	b.want(b.do("GET", "/me", nil), 200, `"maya"`)
}

func TestResetAdminWhileTheServerRuns(t *testing.T) {
	m := newManager(t)
	b := m.browser()
	b.want(b.do("POST", "/setup", login{Code: m.code, Name: "maya", Password: password}), 201, "")
	ben := m.browser()
	hash, _ := auth.Hash("ben's own password")
	if _, err := m.db.AddPerson(t.Context(), store.Person{Name: "ben", Role: int(Operator)}, hash); err != nil {
		t.Fatal(err)
	}
	ben.want(ben.do("POST", "/session", login{Name: "ben", Password: "ben's own password"}), 204, "")

	code, admin, err := auth.ResetAdmin(t.Context(), m.db, "") // as the command does, beside the server
	if err != nil || admin.Name != "maya" {
		t.Fatalf("%+v %v", admin, err)
	}
	b.want(b.do("GET", "/me", nil), 401, `"sign_in"`)
	ben.want(ben.do("GET", "/me", nil), 401, `"sign_in"`)
	b.want(b.do("GET", "/setup", nil), 200, `"needed":true`)
	b.want(b.do("POST", "/setup", login{Code: code, Name: "maya", Password: "the new password"}), 201, `"role":"admin"`)
	b.want(b.do("GET", "/me", nil), 200, `"maya"`)
	ben.want(ben.do("POST", "/session", login{Name: "ben", Password: "ben's own password"}), 204, "")
	ben.want(ben.do("GET", "/me", nil), 200, `"role":"operator"`)
}

func TestAnotherSiteCantSignOut(t *testing.T) {
	m := newManager(t)
	b := m.browser()
	b.want(b.do("POST", "/setup", login{Code: m.code, Name: "maya", Password: password}), 201, "")
	req, _ := http.NewRequestWithContext(t.Context(), "DELETE", m.url+Prefix+"/session", nil)
	req.Header.Set("Origin", "https://evil.example")
	res, err := b.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != 403 {
		t.Fatalf("%d", res.StatusCode)
	}
	b.want(b.do("GET", "/me", nil), 200, `"maya"`)
}

// program sends a token and no cookie, as a script does.
func (m *manager) program(secret string) *browser {
	return &browser{m: m, c: &http.Client{Transport: bearer{secret}}}
}

type bearer struct{ secret string }

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.secret)
	r.Header.Del("Origin")
	return http.DefaultTransport.RoundTrip(r)
}

type madeToken struct {
	Token struct {
		ID     int64  `json:"id"`
		Name   string `json:"name"`
		Role   string `json:"role"`
		MadeBy string `json:"made_by"`
	} `json:"token"`
	Secret string `json:"secret"`
}

func (b *browser) makeToken(name, role string) madeToken {
	b.m.t.Helper()
	a := b.do("POST", "/tokens", map[string]string{"name": name, "role": role})
	b.want(a, 201, `"secret":"csm_`)
	var t madeToken
	if err := json.Unmarshal([]byte(a.body), &t); err != nil {
		b.m.t.Fatal(err)
	}
	return t
}

func TestTokensFromMakingToDeleting(t *testing.T) {
	m := newManager(t)
	b := m.browser()
	b.want(b.do("POST", "/setup", login{Code: m.code, Name: "maya", Password: password}), 201, "")
	grafana := b.makeToken("grafana", "viewer")
	if grafana.Token.MadeBy != "maya" || grafana.Token.Role != "viewer" {
		t.Fatalf("%+v", grafana.Token)
	}
	p := m.program(grafana.Secret)
	p.want(p.do("GET", "/me", nil), 200, `{"name":"grafana","role":"viewer"}`)
	p.want(p.do("GET", "/tokens", nil), 403, `"role"`)

	backup := b.makeToken("backup", "admin")
	admin := m.program(backup.Secret)
	admin.want(admin.do("GET", "/tokens", nil), 200, `"name":"backup"`)
	admin.want(admin.do("POST", "/tokens", map[string]string{"name": "more", "role": "viewer"}), 403, `"people_only"`)

	b.want(b.do("POST", "/tokens", map[string]string{"name": "", "role": "viewer"}), 422, `"invalid"`)
	b.want(b.do("POST", "/tokens", map[string]string{"name": "x", "role": "owner"}), 422, `"invalid"`)
	b.want(b.do("POST", "/tokens", map[string]string{"name": strings.Repeat("n", 101), "role": "viewer"}), 422, `"invalid"`)
	list := b.do("GET", "/tokens?limit=1", nil)
	b.want(list, 200, `"name":"grafana"`)
	if strings.Contains(list.body, "csm_") || !strings.Contains(list.body, `"next":"`) {
		t.Fatalf("a secret in the list, or no next page: %s", list.body)
	}
	var page struct{ Next string }
	_ = json.Unmarshal([]byte(list.body), &page)
	b.want(b.do("GET", "/tokens?limit=1&cursor="+page.Next, nil), 200, `"name":"backup"`)
	for _, bad := range []string{"cursor=nonsense", "cursor=%2B1", "cursor=0", "limit=0", "limit=201", "limit=-5"} {
		b.want(b.do("GET", "/tokens?"+bad, nil), 400, `"invalid"`)
	}

	b.want(b.do("DELETE", "/tokens/"+fmt.Sprint(grafana.Token.ID), nil), 204, "")
	p.want(p.do("GET", "/me", nil), 401, `"sign_in"`)
	b.want(b.do("DELETE", "/tokens/"+fmt.Sprint(grafana.Token.ID), nil), 404, `"no_such_token"`)
}

func TestMyAddressAndSignOutCookie(t *testing.T) {
	m := newManager(t)
	b := m.browser()
	b.want(b.do("POST", "/setup", login{Code: m.code, Name: "maya", Password: password}), 201, "")
	b.want(b.do("GET", "/system/my-address", nil), 200, `{"address":"127.0.0.1"}`)
	a := b.do("DELETE", "/session", nil)
	b.want(a, 204, "")
	if c := a.header.Get("Set-Cookie"); !strings.Contains(c, "csm_session=;") || !strings.Contains(c, "Max-Age=0") {
		t.Fatalf("the browser keeps the old cookie: %q", c)
	}
}

func TestEveryTokenCanBeListed(t *testing.T) {
	m := newManager(t)
	b := m.browser()
	b.want(b.do("POST", "/setup", login{Code: m.code, Name: "maya", Password: password}), 201, "")
	maya, _, _ := m.db.PersonByName(t.Context(), "maya")
	for i := range 201 {
		if _, err := m.db.AddToken(t.Context(), []byte(fmt.Sprintf("%032d", i)), store.Token{Name: fmt.Sprint("t", i), Role: 1, ByID: maya.ID}); err != nil {
			t.Fatal(err)
		}
	}
	var page struct {
		Items []struct{ Name string }
		Next  string
	}
	a := b.do("GET", "/tokens?limit=200", nil)
	_ = json.Unmarshal([]byte(a.body), &page)
	if len(page.Items) != 200 || page.Next == "" {
		t.Fatalf("%d items, next %q", len(page.Items), page.Next)
	}
	a = b.do("GET", "/tokens?limit=200&cursor="+page.Next, nil)
	page.Next = ""
	_ = json.Unmarshal([]byte(a.body), &page)
	if len(page.Items) != 1 || page.Items[0].Name != "t200" || page.Next != "" {
		t.Fatalf("the last page: %s", a.body)
	}
}

func TestTokensOfOthersRoles(t *testing.T) {
	m := newManager(t)
	b := m.browser()
	b.want(b.do("POST", "/setup", login{Code: m.code, Name: "maya", Password: password}), 201, "")
	op := m.program(b.makeToken("deploy", "operator").Secret)
	op.want(op.do("GET", "/me", nil), 200, `"role":"operator"`)
	op.want(op.do("GET", "/tokens", nil), 403, `"role"`)
	backup := b.makeToken("backup", "admin")
	hash, _ := auth.Hash("zoe's own password")
	zoe, err := m.db.AddPerson(t.Context(), store.Person{Name: "zoe", Role: int(Admin)}, hash)
	if err != nil {
		t.Fatal(err)
	}
	z := m.browser()
	z.want(z.do("POST", "/session", login{Name: "zoe", Password: "zoe's own password"}), 204, "")
	zoes := z.makeToken("zoe's", "admin")
	kept := m.program(z.makeToken("zoe's other", "admin").Secret)
	// An admin token may delete another token; a token whose maker was made a viewer acts as a viewer.
	admin := m.program(backup.Secret)
	admin.want(admin.do("DELETE", "/tokens/"+fmt.Sprint(zoes.Token.ID), nil), 204, "")
	if err := m.db.SetRole(t.Context(), zoe.ID, int(Viewer)); err != nil {
		t.Fatal(err)
	}
	kept.want(kept.do("GET", "/tokens", nil), 403, `"role"`)
	kept.want(kept.do("GET", "/me", nil), 200, `"role":"viewer"`)
}

func TestMyBrowserGetsInWhileSomeoneLocksMyName(t *testing.T) {
	m := newManager(t)
	b := m.browser()
	a := b.do("POST", "/setup", login{Code: m.code, Name: "maya", Password: password})
	b.want(a, 201, "")
	b.want(b.do("DELETE", "/session", nil), 204, "")
	a = b.do("POST", "/session", login{Name: "maya", Password: password})
	b.want(a, 204, "")
	var device string
	for _, c := range a.header.Values("Set-Cookie") {
		if strings.HasPrefix(c, "csm_device=") {
			device = c
		}
	}
	for _, part := range []string{"HttpOnly", "SameSite=Strict", "Path=/api/v1/session", "Max-Age=31536000"} {
		if !strings.Contains(device, part) {
			t.Fatalf("the device cookie %q lacks %s", device, part)
		}
	}
	if !strings.Contains(strings.Join(a.header.Values("Set-Cookie"), "\n"), "csm_session=") {
		t.Fatalf("no session cookie beside the device cookie: %v", a.header.Values("Set-Cookie"))
	}
	b.want(b.do("DELETE", "/session", nil), 204, "")

	guesser := m.browser()
	for range 5 {
		guesser.do("POST", "/session", login{Name: "maya", Password: "not the password"})
	}
	guesser.want(guesser.do("POST", "/session", login{Name: "maya", Password: password}), 429, `"too_many_tries"`)
	b.want(b.do("POST", "/session", login{Name: "maya", Password: password}), 204, "")
	b.want(b.do("GET", "/me", nil), 200, `"maya"`)
}

func TestResetKeepsTheNameOverHTTP(t *testing.T) {
	m := newManager(t)
	b := m.browser()
	b.want(b.do("POST", "/setup", login{Code: m.code, Name: "maya", Password: password}), 201, "")
	code, _, _ := auth.ResetAdmin(t.Context(), m.db, "")
	b.want(b.do("POST", "/setup", map[string]string{"code": code, "password": "the new password"}), 201, `{"name":"maya","role":"admin"}`)
	fresh := newManager(t)
	f := fresh.browser()
	f.want(f.do("POST", "/setup", map[string]string{"code": fresh.code, "password": password}), 422, `"invalid"`)
}
