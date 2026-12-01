package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CautiousCapsLock/certsmith/internal/model"
	"github.com/CautiousCapsLock/certsmith/internal/plugin"
	"github.com/CautiousCapsLock/certsmith/internal/update"
)

const adminPW = "correct horse battery"

func TestSharedLogins(t *testing.T) {
	srv, ws := newTestServer(t)
	c := newClient()
	do := func(method, path string, body any) (int, string) {
		code, b, _ := call(t, c, method, srv.URL+path, body, false, nil)
		return code, b
	}
	if code, b := do("POST", "/api/setup", map[string]string{"username": "admin", "password": adminPW}); code != 200 {
		t.Fatal(code, b)
	}
	cfg := map[string]string{"user": "web", "auth": "password", "password": "s3cret", "sudo": "password", "extra": "x"}
	code, b := do("POST", "/api/logins", map[string]any{"name": "Web servers", "config": cfg})
	var made struct{ ID string }
	_ = json.Unmarshal([]byte(b), &made)
	if code != 200 || made.ID == "" {
		t.Fatal(code, b)
	}
	if code, _ := do("POST", "/api/logins", map[string]any{"name": "web SERVERS", "config": cfg}); code == 200 {
		t.Error("two logins with one name")
	}
	stored := ws.St.Snapshot().Logins[0].Config
	if strings.Contains(stored["password"], "s3cret") || stored["extra"] != "" {
		t.Errorf("stored %v", stored)
	}
	if _, st := do("GET", "/api/state", nil); strings.Contains(st, "s3cret") || strings.Contains(st, stored["password"]) || !strings.Contains(st, "Web servers") {
		t.Error("the state must list the login, without its secrets even sealed")
	}

	_ = ws.St.Update(func(db *model.DB) error {
		db.Certificates = append(db.Certificates, model.Certificate{ID: "c1", Name: "c"})
		return nil
	})
	target := map[string]any{"name": "t", "kind": "linux", "cert_id": "c1", "config": map[string]string{"host": "h", "login": made.ID, "password": "left over"}}
	code, b = do("POST", "/api/targets", target)
	if code != 200 {
		t.Fatal(code, b)
	}
	tg := ws.St.Snapshot().Targets[0]
	if tg.Config["password"] != "" {
		t.Error("a password that is not used is kept")
	}
	p, _ := plugin.TargetFor("linux")
	open, err := ws.Eng.OpenConfig(p.Descriptor(), tg.Config)
	if err != nil || open["user"] != "web" || open["password"] != "s3cret" || open["host"] != "h" {
		t.Fatalf("%v %v", open, err)
	}

	// editing with the placeholder keeps the password, and a change reaches the target
	cfg["user"], cfg["password"] = "web2", "********"
	if code, b := do("PUT", "/api/logins/"+made.ID, map[string]any{"name": "Web servers", "config": cfg}); code != 200 {
		t.Fatal(code, b)
	}
	if open, _ = ws.Eng.OpenConfig(p.Descriptor(), tg.Config); open["user"] != "web2" || open["password"] != "s3cret" {
		t.Errorf("%v", open)
	}
	if code, b := do("DELETE", "/api/logins/"+made.ID, nil); code == 200 || !strings.Contains(b, "uses this login") {
		t.Error(code, b)
	}
	target["config"] = map[string]string{"host": "h", "login": "gone"}
	if code, _ := do("POST", "/api/targets", target); code == 200 {
		t.Error("a login that does not exist")
	}

	// a target's own login becomes a shared one without its password being typed again
	own := map[string]any{"name": "own", "kind": "linux", "cert_id": "c1", "config": map[string]string{"host": "h2", "user": "u", "auth": "password", "password": "typed once"}}
	_, b = do("POST", "/api/targets", own)
	var ot struct{ ID string }
	_ = json.Unmarshal([]byte(b), &ot)
	code, b = do("POST", "/api/logins", map[string]any{"name": "from target", "from_target": ot.ID, "config": map[string]string{"user": "u", "auth": "password", "password": "********"}})
	if code != 200 {
		t.Fatal(code, b)
	}
	for _, l := range ws.St.Snapshot().Logins {
		if l.Name == "from target" {
			if pw, _ := ws.Box.Unseal(l.Config["password"]); pw != "typed once" {
				t.Errorf("%q", pw)
			}
		}
	}
}

func TestUpdatingFromThePage(t *testing.T) {
	srv, ws := newTestServer(t)
	c := newClient()
	do := func(body any) (int, string) {
		code, b, _ := call(t, c, "POST", srv.URL+"/api/update/apply", body, false, nil)
		return code, b
	}
	if code, b, _ := call(t, c, "POST", srv.URL+"/api/setup", map[string]string{"username": "admin", "password": adminPW}, false, nil); code != 200 {
		t.Fatal(code, b)
	}
	api := newReleaseHost(t)
	ch := update.New("o/r", "1.0.0")
	ch.APIBase = api
	ws.SetUpdates("1.0.0", ch)
	ch.Check(t.Context())
	req := filepath.Join(ws.DataDir, update.RequestName)
	refused := func(what string, body any) {
		t.Helper()
		if code, b := do(body); code/100 == 2 {
			t.Errorf("%s was accepted: %s", what, b)
		}
		if _, err := os.Stat(req); err == nil {
			t.Errorf("%s left a request", what)
		}
	}
	ok := map[string]string{"version": "v1.1.0", "confirm": adminPW}
	refused("no updater installed", ok)
	ws.UpdaterUnit = filepath.Join(ws.DataDir, "unit")
	refused("the unit is not there", ok)
	_ = os.WriteFile(ws.UpdaterUnit, nil, 0o600)
	refused("a wrong password", map[string]string{"version": "v1.1.0", "confirm": "wrong"})
	refused("no password", map[string]string{"version": "v1.1.0"})
	refused("another version", map[string]string{"version": "v1.0.9", "confirm": adminPW})
	_ = ws.St.Update(func(db *model.DB) error {
		db.Targets = []model.Target{{ID: "t", Name: "busy", Deploying: true}}
		return nil
	})
	refused("a running deployment", ok)
	_ = ws.St.Update(func(db *model.DB) error { db.Targets = nil; return nil })
	if code, b, _ := call(t, newClient(), "POST", srv.URL+"/api/update/apply", ok, false, nil); code/100 == 2 {
		t.Error("without signing in", b)
	}
	if code, b := do(ok); code != 202 {
		t.Fatal(code, b)
	}
	if b, _ := os.ReadFile(req); string(b) != `{"version":"v1.1.0"}` {
		t.Errorf("%s", b)
	}
}

func newReleaseHost(t *testing.T) string {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"tag_name":"v1.1.0","html_url":"https://example.com/r"}`))
	}))
	t.Cleanup(s.Close)
	return s.URL
}
