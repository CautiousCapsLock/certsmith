package targets

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/CautiousCapsLock/certsmith/internal/plugin"
)

type fakeFWB struct {
	mu       sync.Mutex
	srv      *httptest.Server
	certs    map[string][]byte
	policies map[string]map[string]any
	sni      map[string][]map[string]any
	nameAs   string // the name FortiWeb gives an upload, if not the file's
	failPut  string
	writes   []map[string]any
}

func newFakeFWB(t *testing.T) *fakeFWB {
	f := &fakeFWB{certs: map[string][]byte{"old": nil, "certsmith-20240101-aaaa": nil, "certsmith-20230101-cccc": nil},
		policies: map[string]map[string]any{
			"web":  {"name": "web", "certificate": "old", "certificate-type": "disable", "q_ref": 3, "sni": "enable", "sni-certificate": "sni1", "deployment-mode": "server-pool"},
			"shop": {"name": "shop", "certificate": "", "certificate-type": "enable"},
			"http": {"name": "http", "certificate": ""},
		},
		sni: map[string][]map[string]any{"sni1": {{"id": "1", "domain": "fw.lab.example", "local-cert": "certsmith-20240101-aaaa", "certificate-type": "disable"}}}}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeFWB) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	raw, _ := base64.StdEncoding.DecodeString(r.Header.Get("Authorization"))
	var auth map[string]string
	if json.Unmarshal(raw, &auth) != nil || auth["username"] != "admin" || auth["password"] != "pw" || auth["vdom"] != "root" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	reply := func(v any) { _ = json.NewEncoder(w).Encode(map[string]any{"results": v}) }
	ok := func() { reply(map[string]any{"errcode": 0}) }
	q := r.URL.Query()
	switch {
	case r.URL.Path == fwbCerts && r.Method == http.MethodGet:
		var out []map[string]any
		for n := range f.certs {
			out = append(out, map[string]any{"name": n, "q_ref": 0})
		}
		reply(out)
	case r.URL.Path == fwbCerts && r.Method == http.MethodDelete:
		for _, p := range f.policies {
			if p["certificate"] == q.Get("mkey") {
				w.WriteHeader(http.StatusInternalServerError)
				reply(map[string]any{"errcode": -23, "message": "entry is used"})
				return
			}
		}
		for _, ms := range f.sni {
			for _, m := range ms {
				if m["local-cert"] == q.Get("mkey") {
					w.WriteHeader(http.StatusInternalServerError)
					reply(map[string]any{"errcode": -23, "message": "entry is used"})
					return
				}
			}
		}
		delete(f.certs, q.Get("mkey"))
		ok()
	case r.URL.Path == fwbImport:
		_ = r.ParseMultipartForm(1 << 20)
		cf, ch, err1 := r.FormFile("certificateFile")
		_, _, err2 := r.FormFile("keyFile")
		if err1 != nil || err2 != nil || r.FormValue("type") != "certificate" {
			reply(map[string]any{"errcode": -1})
			return
		}
		b, _ := io.ReadAll(cf)
		name := strings.TrimSuffix(ch.Filename, ".crt")
		if f.nameAs != "" {
			name = f.nameAs
		}
		if strings.Count(string(b), "BEGIN CERTIFICATE") < 2 {
			reply(map[string]any{"errcode": -2, "message": "no chain"})
			return
		}
		f.certs[name] = b
		ok()
	case r.URL.Path == fwbPolicies && r.Method == http.MethodGet:
		var out []map[string]any
		for _, p := range f.policies {
			out = append(out, p)
		}
		reply(out)
	case r.URL.Path == fwbPolicies && r.Method == http.MethodPut:
		var in struct{ Data map[string]any }
		_ = json.NewDecoder(r.Body).Decode(&in)
		f.writes = append(f.writes, in.Data)
		if q.Get("mkey") == f.failPut || in.Data["q_ref"] != nil {
			w.WriteHeader(http.StatusInternalServerError)
			reply(map[string]any{"errcode": -5})
			return
		}
		f.policies[q.Get("mkey")] = in.Data
		ok()
	case r.URL.Path == fwbSNI:
		reply([]map[string]any{{"name": "sni1"}})
	case r.URL.Path == fwbSNIMembers && r.Method == http.MethodGet:
		reply(f.sni[q.Get("mkey")])
	case r.URL.Path == fwbSNIMembers && r.Method == http.MethodPut:
		var in struct{ Data map[string]any }
		_ = json.NewDecoder(r.Body).Decode(&in)
		for i, m := range f.sni[q.Get("mkey")] {
			if m["id"] == q.Get("sub_mkey") {
				in.Data["id"] = m["id"]
				f.sni[q.Get("mkey")][i] = in.Data
			}
		}
		ok()
	default:
		w.WriteHeader(http.StatusInternalServerError)
		reply(map[string]any{"errcode": -3})
	}
}

func fwbCfg(t *testing.T, f *fakeFWB, pick ...string) map[string]string {
	cfg := map[string]string{"host": strings.TrimPrefix(f.srv.URL, "https://"), "username": "admin", "password": "pw", "insecure": "true", "_keep_total": "1"}
	res, err := fortiWeb{}.Discover(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	var refs []*devRef
	for _, r := range res.(*deviceFound).Rows {
		for _, p := range pick {
			if r.Value != nil && r.Value.ID == p {
				refs = append(refs, r.Value)
			}
		}
	}
	j, _ := json.Marshal(refs)
	cfg["bindings"] = string(j)
	return cfg
}

func TestFortiWebUploadsThenRepointsPoliciesAndSNI(t *testing.T) {
	f := newFakeFWB(t)
	res, _ := fortiWeb{}.Discover(context.Background(), map[string]string{"host": strings.TrimPrefix(f.srv.URL, "https://"), "username": "admin", "password": "pw", "insecure": "true"})
	rows := res.(*deviceFound).Rows
	if len(rows) != 3 {
		t.Fatalf("%+v", rows)
	}
	cfg := fwbCfg(t, f, "policy|web", "policy|shop", "sni|sni1|1")
	b, _ := realisticBundle(t)
	dt := plugin.NewTrace("deploy")
	msg, err := fortiWeb{}.Deploy(plugin.WithTrace(context.Background(), dt), cfg, b)
	if err != nil {
		t.Fatal(err)
	}
	name := certName("certsmith", b, 60)
	if f.policies["web"]["certificate"] != name || f.policies["shop"]["certificate"] != name || f.sni["sni1"][0]["local-cert"] != name {
		t.Fatalf("%s %+v %+v", msg, f.policies, f.sni)
	}
	if f.policies["shop"]["certificate-type"] != "disable" || !strings.Contains(msg, "own Let's Encrypt") {
		t.Errorf("FortiWeb's own certificate must be switched off for the policy: %s", msg)
	}
	if f.policies["web"]["deployment-mode"] != "server-pool" || f.policies["web"]["sni-certificate"] != "sni1" {
		t.Error("the rest of the policy must be written back as it was")
	}
	// the previous CertSmith certificate was in use until now and is removed, the older one too; another one stays
	if _, ok := f.certs["certsmith-20240101-aaaa"]; ok {
		t.Error("the previous CertSmith certificate, no longer in use, should be gone")
	}
	if _, ok := f.certs["certsmith-20230101-cccc"]; ok {
		t.Error("the oldest CertSmith certificate should be gone")
	}
	if _, ok := f.certs["old"]; !ok {
		t.Error("a certificate CertSmith did not make must stay")
	}
	for _, c := range dt.Calls() {
		if !docMatches(fortiWeb{}.Descriptor().Calls, "deploy", c) {
			t.Errorf("not documented: %s %s", c.Method, c.Path)
		}
	}
}

func TestFortiWebUsesTheNameItGivesTheUpload(t *testing.T) {
	f := newFakeFWB(t)
	f.nameAs = "fw.lab.example"
	cfg := fwbCfg(t, f, "policy|web")
	b, _ := realisticBundle(t)
	if msg, err := (fortiWeb{}).Deploy(context.Background(), cfg, b); err != nil || f.policies["web"]["certificate"] != "fw.lab.example" {
		t.Fatalf("%q %v", msg, err)
	}
}

func TestFortiWebPutsEverythingBack(t *testing.T) {
	f := newFakeFWB(t)
	cfg := fwbCfg(t, f, "sni|sni1|1", "policy|web")
	f.failPut = "web"
	b, _ := realisticBundle(t)
	if _, err := (fortiWeb{}).Deploy(context.Background(), cfg, b); err == nil || !strings.Contains(err.Error(), "put back") {
		t.Fatalf("err = %v", err)
	}
	if f.sni["sni1"][0]["local-cert"] != "certsmith-20240101-aaaa" || f.policies["web"]["certificate"] != "old" {
		t.Errorf("%+v %+v", f.sni, f.policies)
	}
	for _, wr := range f.writes {
		if wr["q_ref"] != nil {
			t.Error("fields FortiWeb only reports were sent back")
		}
	}
	// an entry that has gone stops everything before a change
	delete(f.policies, "web")
	f.failPut = ""
	n := len(f.certs)
	if _, err := (fortiWeb{}).Deploy(context.Background(), cfg, b); err == nil || !strings.Contains(err.Error(), "no longer on the device") || len(f.certs) != n {
		t.Errorf("err = %v", err)
	}
	cfg["password"] = "wrong"
	if _, err := (fortiWeb{}).Test(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "Trusted Hosts") {
		t.Errorf("err = %v", err)
	}
}
