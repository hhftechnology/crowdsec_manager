package agent

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const crowdsec = `{"services":[{"name":"cs","in":"docker","target":"crowdsec","commands":["cscli","crowdsec"],
	"folders":["/etc/crowdsec/"],"restart":true,"api":"http://crowdsec:8080"},{"name":"ssh","in":"system"}],"terminal":true}`

// load writes a policy file in a folder of its own, where only mode can be wrong.
func load(t *testing.T, text string, mode os.FileMode) (Policy, error) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil { // whatever umask the tests run with
		t.Fatal(err)
	}
	file := filepath.Join(dir, "helper.json")
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, mode); err != nil {
		t.Fatal(err)
	}
	return LoadPolicy(file)
}

func TestLoadPolicy(t *testing.T) {
	for _, mode := range []os.FileMode{0o600, 0o644} {
		got, err := load(t, crowdsec, mode)
		want := Policy{Services: []Service{
			{
				Name: "cs", In: InDocker, Target: "crowdsec", Commands: []string{"cscli", "crowdsec"}, Folders: []string{"/etc/crowdsec"},
				Restart: true, API: "http://crowdsec:8080",
			},
			{Name: "ssh", In: InSystem},
		}, Terminal: true}
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("got %+v, %v", got, err)
		}
	}
	if got, err := load(t, "{}\n", 0o600); err != nil || len(got.Services) != 0 || got.Terminal {
		t.Errorf("an empty one: %+v, %v", got, err)
	}
}

func TestPolicyOthersCanChange(t *testing.T) {
	for _, mode := range []os.FileMode{0o620, 0o602, 0o666} {
		if _, err := load(t, crowdsec, mode); err == nil || !strings.Contains(err.Error(), "chmod go-w") {
			t.Errorf("mode %o: %v", mode, err)
		}
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "helper.json")
	if err := os.WriteFile(file, []byte(crowdsec), 0o600); err != nil {
		t.Fatal(err)
	}
	for mode, ok := range map[os.FileMode]bool{0o777: false, 0o775: false, 0o755: true, 0o777 | os.ModeSticky: true} {
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadPolicy(file); (err == nil) != ok {
			t.Errorf("folder with mode %v: %v", mode, err)
		}
	}
}

func TestPolicyIsNoFile(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadPolicy(filepath.Join(dir, "absent")); !os.IsNotExist(unwrapAll(err)) {
		t.Errorf("missing: %v", err)
	}
	if _, err := LoadPolicy(dir); err == nil {
		t.Error("a folder was accepted")
	}
	if _, err := load(t, `{"services":[]}`+strings.Repeat(" ", 1<<20), 0o600); err == nil {
		t.Error("a huge file was accepted")
	}
}

func unwrapAll(err error) error {
	for {
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return err
		}
		err = u.Unwrap()
	}
}

func TestShellInPolicy(t *testing.T) {
	for _, command := range []string{
		"sh", "bash", "ash", "dash", "zsh", "env", "docker", "busybox", "nsenter", "sudo", "su", "python3", "perl", "ssh", "xargs", "find", "awk",
		"/bin/sh", "/usr/local/bin/cscli", "./cscli", "cscli ", "CSCLI", "", "sh -c id", "systemctl", "nginx", "cat",
	} {
		text := `{"services":[{"name":"edge","in":"docker","commands":["cscli","` + command + `"]}]}`
		if _, err := load(t, text, 0o600); err == nil || !strings.Contains(err.Error(), `"edge"`) || !strings.Contains(err.Error(), "only cscli and crowdsec") {
			t.Errorf("command %q: err = %v", command, err)
		}
	}
}

func TestBadPolicies(t *testing.T) {
	service := func(rest string) string { return `{"services":[{"name":"edge","in":"docker"` + rest + `}]}` }
	for name, text := range map[string]string{
		"nothing":              "",
		"no JSON":              "services: []",
		"null":                 "null",
		"cut off":              crowdsec[:len(crowdsec)/2],
		"unknown field":        `{"shell":true}`,
		"unknown in a service": service(`,"command":["cscli"]`),
		"programs":             service(`,"Programs":true`),
		"something behind":     `{} {}`,
		"rubbish behind":       `{}}`,
		"no name":              `{"services":[{"in":"docker"}]}`,
		"odd name":             `{"services":[{"name":"../x","in":"docker"}]}`,
		"twice":                `{"services":[{"name":"a","in":"docker"},{"name":"a","in":"system"}]}`,
		"nowhere":              `{"services":[{"name":"a"}]}`,
		"elsewhere":            `{"services":[{"name":"a","in":"kubernetes"}]}`,
		"odd target":           service(`,"target":"a b"`),
		"option as target":     service(`,"target":"--all"`),
		"relative folder":      service(`,"folders":["etc"]`),
		"empty folder":         service(`,"folders":[""]`),
		"everything":           service(`,"folders":["/"]`),
		"everything, hidden":   service(`,"folders":["/etc/.."]`),
		"everything, doubled":  service(`,"folders":["//"]`),
		"dots":                 service(`,"folders":["/etc/crowdsec/../x"]`),
		"API of another kind":  service(`,"api":"ftp://127.0.0.1"`),
		"API without a scheme": service(`,"api":"127.0.0.1:8080"`),
		"API without a host":   service(`,"api":"http://:8080"`),
		"API public":           service(`,"api":"http://8.8.8.8:8080"`),
		"API of a cloud":       service(`,"api":"http://169.254.169.254"`),
		"API on all addresses": service(`,"api":"http://0.0.0.0:8080"`),
		"API with a path":      service(`,"api":"http://127.0.0.1/v1"`),
		"API with a query":     service(`,"api":"http://127.0.0.1/?a=b"`),
		"API with a fragment":  service(`,"api":"http://127.0.0.1/#a"`),
		"API with an odd name": service(`,"api":"http://a%20b"`),
		"API, not an address":  service(`,"api":"http://[::1"`),
	} {
		if got, err := load(t, text, 0o600); err == nil {
			t.Errorf("%s: accepted as %+v", name, got)
		}
	}
	for _, api := range []string{"http://secret-name:secret-word@127.0.0.1", "http://secret:secret-word@127.0.0.1:x", "http://127.0.0.1:secret"} {
		if _, err := load(t, service(`,"api":"`+api+`"`), 0o600); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: err = %v", api, err)
		}
	}
	for _, api := range []string{"http://127.0.0.1:8080", "https://10.0.0.5:8080/", "http://[::1]:8080", "http://crowdsec_1:8080", "http://localhost"} {
		if _, err := load(t, service(`,"api":"`+api+`"`), 0o600); err != nil {
			t.Errorf("%s: %v", api, err)
		}
	}
}

// Who can write where the policy is could give itself every right.
func TestPolicyGivesNotItselfAway(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir, dir+"-link"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(dir + "-link") })
	file := filepath.Join(dir, "helper.json")
	for folder, ok := range map[string]bool{dir: false, filepath.Dir(dir): false, dir + "-link": false, dir + "/below": true, dir + "-other": true} {
		text := `{"services":[{"name":"edge","in":"system","folders":["` + folder + `"]}]}`
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadPolicy(file); (err == nil) != ok {
			t.Errorf("folder %s: %v", folder, err)
		}
	}
}
