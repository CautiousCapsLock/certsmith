package targets

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"
)

func TestAServerStartedByAShellIsReadThroughIt(t *testing.T) {
	sep := func(s ...string) string { return strings.Join(s, "\x1f") + "\x1f" }
	want := pyArgs{kind: "hypercorn", cert: "/tls/c.pem", key: "/tls/k.pem", binds: []string{"0.0.0.0:443"}}
	for _, script := range []string{
		"hypercorn --certfile /tls/c.pem --keyfile /tls/k.pem --bind 0.0.0.0:443 main:app",
		"exec hypercorn --certfile=/tls/c.pem --keyfile '/tls/k.pem' -b \"0.0.0.0:443\" main:app",
		"cd /app && PYTHONUNBUFFERED=1 exec /venv/bin/hypercorn --certfile /tls/c.pem --keyfile /tls/k.pem --bind 0.0.0.0:443 main:app",
		"set -e; python -m hypercorn --certfile /tls/c.pem --keyfile /tls/k.pem --bind 0.0.0.0:443 main:app",
	} {
		for _, sh := range []string{"/bin/sh", "sh", "/usr/bin/bash", "dash"} {
			got, ok := parsePyCmd(sep(sh, "-c", script))
			if !ok || !reflect.DeepEqual(got, want) {
				t.Errorf("%s -c %q:\n got %+v %v\nwant %+v", sh, script, got, ok, want)
			}
		}
	}
	for _, script := range []string{"python app.py", "echo hypercorn", "hypercorn 'unclosed", ""} {
		if a, ok := parsePyCmd(sep("sh", "-c", script)); ok && script != "echo hypercorn" {
			t.Errorf("%q read as %+v", script, a)
		}
	}
}

func TestLinuxPlainFilesAreReplacedWithWhateverRestartIsChosen(t *testing.T) {
	f, cfg := newFakeLinux(t)
	_, port, _ := strings.Cut(f.web.Addr().String(), ":")
	b, _ := realisticBundle(t)
	for _, c := range []struct {
		x               binding
		docker, systemd string
		note            string
	}{
		{binding{Type: "files", Container: "app", Port: port}, "restart app", "", ""},
		{binding{Type: "files", Unit: "myapp", Port: port}, "", "restart myapp", ""},
		{binding{Type: "files", Manual: true}, "", "", "not checked: no port was given"},
	} {
		x := c.x
		x.ID, x.Where, x.Cert, x.Key = "f", "Files "+x.Unit+x.Container, f.cert, f.key
		f.file("docker", "", 0o644)
		f.file("systemctl", "", 0o644)
		f.choose(cfg, x)
		msg, err := (linuxTarget{}).Deploy(context.Background(), cfg, b)
		if err != nil || !strings.Contains(msg, c.note) {
			t.Fatalf("%+v: %q %v", x, msg, err)
		}
		if !strings.Contains(f.read("docker"), c.docker) || !strings.Contains(f.read("systemctl"), c.systemd) ||
			(c.docker == "" && f.read("docker") != "") || (c.systemd == "" && f.read("systemctl") != "") {
			t.Errorf("%+v: docker %q systemctl %q", x, f.read("docker"), f.read("systemctl"))
		}
		if !strings.Contains(f.read("etc/web.pem"), string(b.CertPEM[:60])) || !strings.Contains(f.read("etc/web.key"), string(b.KeyPEM[:40])) {
			t.Errorf("%+v: the files were not replaced", x)
		}
	}
	for _, bad := range []binding{
		{Type: "apache", Unit: "apache2", Ctl: "apache2ctl", Manual: true, Port: port}, // only files are entered by hand
		{Type: "files", Unit: "a b", Port: port},
		{Type: "files", Container: "x;y"},
		{Type: "files", Port: "0"},
		{Type: "apache", Unit: "", Ctl: "apache2ctl", Port: port}, // only files may restart nothing
	} {
		bad.ID, bad.Where, bad.Cert = "x", "x", f.cert
		f.choose(cfg, bad)
		if _, err := (linuxTarget{}).Deploy(context.Background(), cfg, b); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	if p := (linuxTarget{}).DefaultProbes(map[string]string{"host": "h", "bindings": `[{"id":"f","type":"files","cert":"/c.pem","where":"w"}]`}); len(p) != 0 {
		t.Errorf("a service without a port has nothing to watch: %v", p)
	}
}

func TestLinuxCertificateFilesInAContainerAreFound(t *testing.T) {
	f, cfg := newFakeLinux(t)
	b, _ := realisticBundle(t)
	const id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	f.file("srv/app/tls/server.crt", string(b.CertPEM), 0o644)
	f.file("srv/app/tls/server.key", string(b.KeyPEM), 0o600)
	f.file("srv/app/tls/ca.pem", string(b.ChainPEM), 0o644)                     // a CA's certificate: not offered
	f.file("srv/app/other/both.pem", string(b.CertPEM)+string(b.KeyPEM), 0o600) // certificate and key in one file
	f.file("srv/app/lonely/site.crt", string(b.CertPEM), 0o644)                 // no key beside it
	f.file("srv/app/lonely/a.key", "x", 0o600)
	f.file("srv/app/lonely/b.key", "x", 0o600)
	inspect, _ := json.Marshal([]map[string]any{{
		"Name": "/quart-app", "Config": map[string]any{"WorkingDir": "/app"},
		"Mounts":          []map[string]any{{"Type": "bind", "Source": f.dir + "/srv/app", "Destination": "/app/certs"}, {"Type": "bind", "Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock"}},
		"HostConfig":      map[string]any{"NetworkMode": "bridge"},
		"NetworkSettings": map[string]any{"Ports": map[string]any{"443/tcp": []map[string]string{{"HostPort": "8443"}}}},
	}})
	f.file("inspect.json", string(inspect), 0o644)
	f.file("bin/docker", "#!/bin/sh\nd=\"$(dirname \"$0\")/..\"\necho \"$*\" >> \"$d/docker\"\ncase $1 in\n ps) echo "+id+" ;;\n inspect) if [ \"$2\" = -f ]; then echo true; else cat \"$d/inspect.json\"; fi ;;\nesac\n", 0o755)
	manual := binding{ID: "m", Type: "files", Manual: true, Unit: "legacy", Where: "Files legacy", Cert: f.cert, Key: f.key}
	f.choose(cfg, manual)

	got, err := (linuxTarget{}).Discover(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	res := got.(*linuxFound)
	rows := map[string]linuxRow{}
	for _, r := range res.Rows {
		rows[strings.Join(r.Files, " ")] = r
	}
	tls := f.dir + "/srv/app/tls/"
	r, ok := rows[tls+"server.key "+tls+"server.crt"]
	if !ok || r.Value == nil || r.Value.Container != "quart-app" || r.Value.Port != "8443" || r.Value.Type != "files" || r.Why != "" || !r.Restart {
		t.Fatalf("the certificate and its key: %+v (rows %v, notes %v)", r, keysOf(rows), res.Notes)
	}
	if !strings.Contains(r.Where, "quart-app:8443") || r.Subject == "" {
		t.Errorf("%+v", r)
	}
	if r, ok := rows[f.dir+"/srv/app/other/both.pem"]; !ok || r.Value == nil || r.Value.Key != "" {
		t.Errorf("a file holding both: %+v", r)
	}
	if r, ok := rows[f.dir+"/srv/app/lonely/site.crt"]; !ok || r.Value != nil || !strings.Contains(r.Why, "No key file") {
		t.Errorf("a certificate whose key is not known must not be offered: %+v", r)
	}
	for k := range rows {
		if strings.Contains(k, "ca.pem") || strings.Contains(k, "docker.sock") {
			t.Errorf("offered %s", k)
		}
	}
	if r, ok := rows[f.key+" "+f.cert]; !ok || r.Value == nil || !r.Value.Manual || r.Where != "Files legacy" {
		t.Errorf("a service entered by hand is shown again: %+v", r)
	}
}

func keysOf(m map[string]linuxRow) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// A service that reads its certificate only once one is put in its folder: the files are created, the key for
// its owner alone, and taken away again when the deployment fails.
func TestLinuxFilesThatAreNotThereYetAreCreated(t *testing.T) {
	f, cfg := newFakeLinux(t)
	b, _ := realisticBundle(t)
	for name, spoil := range map[string]bool{"deployed": false, "put back": true} {
		dir := f.dir + "/srv/" + strings.ReplaceAll(name, " ", "") + "/certs"
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		x := binding{ID: "m", Type: "files", Manual: true, Container: "app", Where: "Docker container app", Cert: dir + "/tls.crt", Key: dir + "/tls.key"}
		f.choose(cfg, x)
		_ = os.Remove(f.dir + "/stopped")
		if spoil {
			f.file("stopped", "", 0o644) // the container does not come back
		}
		_, err := (linuxTarget{}).Deploy(context.Background(), cfg, b)
		if spoil {
			if err == nil || !strings.Contains(err.Error(), "previous files back") {
				t.Fatalf("%s: %v", name, err)
			}
			for _, p := range []string{x.Cert, x.Key} {
				if _, serr := os.Stat(p); !os.IsNotExist(serr) {
					t.Errorf("%s: %s was created and must be gone again", name, p)
				}
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !strings.Contains(f.read(strings.TrimPrefix(x.Key, f.dir+"/")), string(b.KeyPEM[:40])) || !strings.Contains(f.read(strings.TrimPrefix(x.Cert, f.dir+"/")), string(b.CertPEM[:60])) {
			t.Fatalf("%s: the files do not hold the certificate", name)
		}
		ki, _ := os.Stat(x.Key)
		ci, _ := os.Stat(x.Cert)
		if ki.Mode().Perm() != 0o600 || ci.Mode().Perm() != 0o644 {
			t.Errorf("%s: key %v, certificate %v", name, ki.Mode().Perm(), ci.Mode().Perm())
		}
		if !strings.Contains(f.sent(), "install -m 600 /dev/null "+x.Key) {
			t.Errorf("the key must be made private before anything is written to it: %s", f.sent())
		}
	}

	// the check before saving says so, and the sudo rules cover it
	dir := f.dir + "/srv/fresh/certs"
	_ = os.MkdirAll(dir, 0o755)
	x := binding{ID: "m", Type: "files", Manual: true, Unit: "legacy", Where: "Files legacy", Cert: dir + "/tls.crt", Key: dir + "/tls.key"}
	f.choose(cfg, x)
	got, err := (linuxTarget{}).Discover(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	var row *linuxRow
	for _, r := range got.(*linuxFound).Rows {
		if r.Value != nil && r.Value.Manual {
			row = &r
		}
	}
	if row == nil || row.Why != "" || strings.Join(row.Create, " ") != x.Key+" "+x.Cert {
		t.Fatalf("%+v", row)
	}
	rules := strings.Join(row.Rules, "\n")
	for _, want := range []string{"install -m 600 /dev/null " + x.Key, "install -m 644 /dev/null " + x.Cert, "rm -f -- " + x.Key, "stat -c %f/%u/%U -- " + dir + " "} {
		if !strings.Contains(rules, want) {
			t.Errorf("no rule for %q in\n%s", want, rules)
		}
	}

	// a folder that is not there is still refused
	x.Cert, x.Key = f.dir+"/nowhere/tls.crt", f.dir+"/nowhere/tls.key"
	f.choose(cfg, x)
	if _, err := (linuxTarget{}).Deploy(context.Background(), cfg, b); err == nil || !strings.Contains(err.Error(), "does not exist, nor does its folder") {
		t.Errorf("err = %v", err)
	}
}

func TestLinuxFilesOfAnOwnerTheHostDoesNotKnowAreWrittenAsThatOwner(t *testing.T) {
	f, cfg := newFakeLinux(t)
	b, _ := realisticBundle(t)
	// every file and folder of the test belongs to uid 10001, which the host has no account for (a container's
	// user); setpriv, which sudo runs as root, takes the owner's ids
	inner, err := exec.LookPath("stat")
	if err != nil {
		t.Fatal(err)
	}
	if _, serr := os.Stat(f.dir + "/bin/stat"); serr == nil {
		_ = os.Rename(f.dir+"/bin/stat", f.dir+"/bin/stat0")
		inner = f.dir + "/bin/stat0"
	}
	f.file("bin/stat", "#!/bin/sh\n[ \"$2\" != %g ] || { echo 10001; exit; }\n"+"o=$("+inner+" \"$@\") || exit\necho \"$o\" | sed \"s#/$(id -u)/[^/]*\\$#/10001/UNKNOWN#\"\n", 0o755)
	f.file("bin/setpriv", "#!/bin/sh\necho \"$*\" >> \"$(dirname \"$0\")/../setpriv\"\nwhile [ \"$1\" != -- ]; do shift; done\nshift\nexec \"$@\"\n", 0o755)

	dir := f.dir + "/srv/app/certs"
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	f.file("srv/app/certs/tls.crt", "old", 0o644) // there, and the key is not yet
	x := binding{ID: "m", Type: "files", Manual: true, Unit: "app", Where: "Files app", Cert: dir + "/tls.crt", Key: dir + "/tls.key"}
	f.choose(cfg, x)
	if _, err := (linuxTarget{}).Deploy(context.Background(), cfg, b); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.read("srv/app/certs/tls.crt"), string(b.CertPEM[:60])) || !strings.Contains(f.read("srv/app/certs/tls.key"), string(b.KeyPEM[:40])) {
		t.Fatal("the files do not hold the certificate")
	}
	ran := f.read("setpriv")
	// the old contents are read as the owner too, never as root: the path is in the owner's hands (audit 2026-12-14)
	for _, want := range []string{"--reuid=10001 --regid=10001 --clear-groups -- tee -- " + x.Cert, "--reuid=10001 --regid=10001 --clear-groups -- install -m 600 /dev/null " + x.Key,
		"--reuid=10001 --regid=10001 --clear-groups -- cat -- " + x.Cert} {
		if !strings.Contains(ran, want) {
			t.Errorf("not run through setpriv: %q in\n%s", want, ran)
		}
	}
	if strings.Contains(f.sent(), "#10001") {
		t.Errorf("sudo was asked to run as a numeric id: %s", f.sent())
	}

	got, err := (linuxTarget{}).Discover(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	var rules string
	for _, r := range got.(*linuxFound).Rows {
		if r.Value != nil && r.Value.Manual {
			if r.Why != "" {
				t.Fatalf("refused: %s", r.Why)
			}
			rules = strings.Join(r.Rules, "\n")
		}
	}
	for _, want := range []string{"(root) NOPASSWD: " + f.dir + "/bin/setpriv --reuid=10001 --regid=10001 --clear-groups -- tee -- " + x.Cert, "/bin/stat -c %g -- " + x.Cert} {
		if !strings.Contains(rules, want) {
			t.Errorf("no rule %q in\n%s", want, rules)
		}
	}
}

// A certificate file that also holds the private key (no separate key file) is created for its owner
// alone, like a key file. Security audit 2026-12-14.
func TestACombinedCertificateAndKeyFileIsCreatedPrivate(t *testing.T) {
	combined := binding{Cert: "/srv/app/tls.pem"}
	if m := newMode(combined, combined.Cert); m != "600" {
		t.Errorf("combined file: mode %s", m)
	}
	split := binding{Cert: "/srv/app/tls.crt", Key: "/srv/app/tls.key", Chain: "/srv/app/chain.pem"}
	for p, want := range map[string]string{split.Cert: "644", split.Key: "600", split.Chain: "644"} {
		if m := newMode(split, p); m != want {
			t.Errorf("%s: mode %s, want %s", p, m, want)
		}
	}
}
