package targets

import (
	"context"
	"encoding/json"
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
