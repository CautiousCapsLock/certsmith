package targets

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	pkcs12 "software.sslmate.com/src/go-pkcs12"

	"github.com/CautiousCapsLock/certsmith/internal/plugin"
)

type fakeADC struct {
	mu       sync.Mutex
	srv      *httptest.Server
	certs    map[string]bool
	members  map[string][]map[string]any // group -> members
	ignore   bool                        // accept member changes but keep the old value
	failPut  string                      // group whose member change is refused
	uploaded []byte
	vdoms    []string
}

func newFakeADC(t *testing.T) *fakeADC {
	f := &fakeADC{certs: map[string]bool{"old-web": true, "certsmith-20240101-aaaa": true, "certsmith-20250101-bbbb": true, "certsmith-20230101-cccc": true},
		members: map[string][]map[string]any{
			"web-group": {{"mkey": "1", "local_cert": "old-web", "default": "enable", "intermediate_cag": ""}},
			"api-group": {{"mkey": "1", "local_cert": "old-web", "default": "enable"}, {"mkey": "2", "local_cert": "other", "default": "disable"}},
		}}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeADC) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	reply := func(v any) { _ = json.NewEncoder(w).Encode(map[string]any{"payload": v}) }
	if r.URL.Path == adcLogin {
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in["username"] != "admin" || in["password"] != "pw" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"token": "tok"})
		return
	}
	if r.Header.Get("Authorization") != "Bearer tok" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	f.vdoms = append(f.vdoms, r.URL.Query().Get("vdom"))
	q := r.URL.Query()
	switch {
	case r.URL.Path == adcGroups:
		reply([]map[string]any{{"mkey": "web-group"}, {"mkey": "api-group"}})
	case r.URL.Path == adcProfiles:
		reply([]map[string]any{{"mkey": "web-ssl", "local_certificate_group": "web-group"}})
	case r.URL.Path == adcVirtuals:
		reply([]map[string]any{{"mkey": "vs-web", "client_ssl_profile": "web-ssl"}})
	case r.URL.Path == adcMembers && r.Method == http.MethodGet:
		reply(f.members[q.Get("pkey")])
	case r.URL.Path == adcMembers && r.Method == http.MethodPut:
		if q.Get("pkey") == f.failPut {
			reply(-1)
			return
		}
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		for i, m := range f.members[q.Get("pkey")] {
			if m["mkey"] == q.Get("mkey") && !f.ignore {
				f.members[q.Get("pkey")][i] = in
			}
		}
		reply(0)
	case r.URL.Path == adcCerts && r.Method == http.MethodGet:
		var out []map[string]any
		for n := range f.certs {
			out = append(out, map[string]any{"mkey": n})
		}
		reply(out)
	case r.URL.Path == adcCerts && r.Method == http.MethodDelete:
		for _, ms := range f.members {
			for _, m := range ms {
				if m["local_cert"] == q.Get("mkey") {
					reply(-10)
					return
				}
			}
		}
		delete(f.certs, q.Get("mkey"))
		reply(0)
	case r.URL.Path == adcUpload:
		_ = r.ParseMultipartForm(1 << 20)
		file, _, err := r.FormFile("cert")
		if err != nil || r.FormValue("type") != "PKCS12" || r.FormValue("vdom") != "root" {
			reply(-1)
			return
		}
		f.uploaded, _ = io.ReadAll(file)
		if _, _, _, err := pkcs12.DecodeChain(f.uploaded, r.FormValue("passwd")); err != nil {
			reply(-2)
			return
		}
		f.certs[r.FormValue("mkey")] = true
		reply(0)
	default:
		http.NotFound(w, r)
	}
}

func adcCfg(t *testing.T, f *fakeADC) map[string]string {
	cfg := map[string]string{"host": strings.TrimPrefix(f.srv.URL, "https://"), "username": "admin", "password": "pw", "insecure": "true", "_keep_total": "2"}
	res, err := fortiADC{}.Discover(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	var refs []*devRef
	for _, r := range res.(*deviceFound).Rows {
		if r.Value != nil && (r.Value.Parent == "web-group" || r.Value.Member == "1") {
			refs = append(refs, r.Value)
		}
	}
	j, _ := json.Marshal(refs)
	cfg["bindings"] = string(j)
	return cfg
}

func TestFortiADCPointsTheTickedGroupMembersAtTheNewCertificate(t *testing.T) {
	f := newFakeADC(t)
	cfg := adcCfg(t, f)
	res, _ := fortiADC{}.Discover(context.Background(), cfg)
	rows := res.(*deviceFound).Rows
	if len(rows) != 3 || !strings.Contains(rows[0].Subject, "vs-web") || rows[0].Name != "" || !strings.Contains(rows[1].Where, "member 1 (default)") {
		t.Fatalf("%+v", rows)
	}
	b, _ := realisticBundle(t)
	dt := plugin.NewTrace("deploy")
	msg, err := fortiADC{}.Deploy(plugin.WithTrace(context.Background(), dt), cfg, b)
	if err != nil {
		t.Fatal(err)
	}
	name := certName("certsmith", b, 60)
	if !f.certs[name] || f.members["web-group"][0]["local_cert"] != name || f.members["api-group"][0]["local_cert"] != name || f.members["api-group"][1]["local_cert"] != "other" {
		t.Fatalf("%s %+v", msg, f.members)
	}
	if f.members["web-group"][0]["default"] != "enable" {
		t.Error("the member's other settings must be kept")
	}
	if _, leaf, chain, _ := pkcs12.DecodeChain(f.uploaded, "x"); leaf != nil || len(chain) > 0 {
		t.Error("the upload must be protected by a password")
	}
	// the newest older one is kept; the oldest ones go; one in use would stay
	if !f.certs["certsmith-20250101-bbbb"] || f.certs["certsmith-20240101-aaaa"] || f.certs["certsmith-20230101-cccc"] || !f.certs["old-web"] {
		t.Errorf("pruning: %v", f.certs)
	}
	for _, v := range f.vdoms {
		if v != "root" {
			t.Fatalf("a call without the VDOM: %v", f.vdoms)
		}
	}
	for _, c := range dt.Calls() {
		if !docMatches(fortiADC{}.Descriptor().Calls, "deploy", c) {
			t.Errorf("not documented: %s %s", c.Method, c.Path)
		}
		if strings.Contains(c.Path+c.Detail, "pw") || strings.Contains(c.Path, "passwd") {
			t.Errorf("a secret in the call log: %+v", c)
		}
	}
	// the same certificate again changes nothing
	if msg, err := (fortiADC{}).Deploy(context.Background(), cfg, b); err != nil || !strings.Contains(msg, "already on the device") || strings.Contains(msg, "updated") {
		t.Errorf("%q %v", msg, err)
	}
}

func TestFortiADCPutsMembersBackWhenOneFails(t *testing.T) {
	for name, spoil := range map[string]func(*fakeADC){
		"refused":       func(f *fakeADC) { f.failPut = "api-group" },
		"silently kept": func(f *fakeADC) { f.ignore = true },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeADC(t)
			cfg := adcCfg(t, f)
			spoil(f)
			b, _ := realisticBundle(t)
			if _, err := (fortiADC{}).Deploy(context.Background(), cfg, b); err == nil {
				t.Fatal("no error")
			}
			f.ignore = false
			for g, ms := range f.members {
				for _, m := range ms {
					if m["local_cert"] != "old-web" && m["local_cert"] != "other" {
						t.Errorf("%s was not put back: %v", g, m)
					}
				}
			}
		})
	}
}

func TestFortiADCRefusesAMemberThatHasGone(t *testing.T) {
	f := newFakeADC(t)
	cfg := adcCfg(t, f)
	f.members["api-group"] = f.members["api-group"][1:]
	b, _ := realisticBundle(t)
	if _, err := (fortiADC{}).Deploy(context.Background(), cfg, b); err == nil || !strings.Contains(err.Error(), "no longer on the device") {
		t.Fatalf("err = %v", err)
	}
	if f.members["web-group"][0]["local_cert"] != "old-web" || len(f.certs) != 4 {
		t.Error("something was changed")
	}
	cfg["password"] = "wrong"
	if _, err := (fortiADC{}).Test(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "did not accept") {
		t.Errorf("err = %v", err)
	}
}
