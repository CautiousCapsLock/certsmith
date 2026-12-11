package targets

import (
	"context"
	"reflect"
	"strings"
	"testing"
)

func TestGunicornAndHypercornCommandLinesAreRead(t *testing.T) {
	sep := func(s ...string) string { return strings.Join(s, "\x1f") + "\x1f" }
	for cmd, want := range map[string]pyArgs{
		sep("/opt/venv/bin/python3", "/opt/venv/bin/gunicorn", "--certfile", "/etc/a.pem", "--keyfile=/etc/a.key", "-b", "0.0.0.0:8443", "app:app"): {
			kind: "gunicorn", cert: "/etc/a.pem", key: "/etc/a.key", binds: []string{"0.0.0.0:8443"}, defaultConfigInWorkDir: true},
		sep("python3", "-m", "gunicorn", "-c", "/etc/g.conf.py", "app:app"): {kind: "gunicorn", config: "/etc/g.conf.py"},
		sep("/usr/bin/gunicorn3", "app:app"):                                {kind: "gunicorn", defaultConfigInWorkDir: true},
		sep("/opt/v/bin/hypercorn", "--bind", "unix:/run/x.sock", "--bind", "[::]:9443", "--certfile", "tls/c.pem", "--keyfile", "tls/k.pem", "main:app"): {
			kind: "hypercorn", cert: "tls/c.pem", key: "tls/k.pem", binds: []string{"unix:/run/x.sock", "[::]:9443"}},
		sep("hypercorn", "--config", "file:conf.py", "main:app"): {kind: "hypercorn", config: "file:conf.py"},
	} {
		got, ok := parsePyCmd(cmd)
		if !ok || !reflect.DeepEqual(got, want) {
			t.Errorf("%q:\n got %+v\nwant %+v", cmd, got, want)
		}
	}
	if _, ok := parsePyCmd(sep("/usr/bin/python3", "/srv/not-gunicorn.py")); ok {
		t.Error("a script that is only named like it")
	}
	if p := pyPort([]string{"unix:/run/x.sock", "[::]:9443"}); p != "9443" {
		t.Error(p)
	}
	if p := pyPort(nil); p != "8000" {
		t.Error(p)
	}
	text := []byte("import os\nbind = ['0.0.0.0:8101']\ncertfile = \"/etc/ssl/g.pem\"\n  keyfile='/etc/ssl/g.key'\n# certfile = '/old'\n")
	if pyCertRe.FindSubmatch(text) == nil || string(pyCertRe.FindSubmatch(text)[1]) != "/etc/ssl/g.pem" || string(pyKeyRe.FindSubmatch(text)[1]) != "/etc/ssl/g.key" || string(pyBindRe.FindSubmatch(text)[1]) != "0.0.0.0:8101" {
		t.Error("the configuration file was not read")
	}
}

func TestLinuxGunicornIsReloadedNotRestarted(t *testing.T) {
	f, cfg := newFakeLinux(t)
	x := f.apache()
	x.Type, x.Unit, x.Ctl, x.Where = "gunicorn", "myapp", "", "Gunicorn myapp:"+x.Port
	f.choose(cfg, x)
	b, _ := realisticBundle(t)
	if msg, err := (linuxTarget{}).Deploy(context.Background(), cfg, b); err != nil || !strings.Contains(msg, "Gunicorn myapp") {
		t.Fatalf("%q %v", msg, err)
	}
	if got := f.read("systemctl"); !strings.Contains(got, "reload-or-restart myapp") || strings.Contains(f.sent(), "apache2ctl") {
		t.Errorf("%q", got)
	}
	x.Type = "uwsgi"
	f.choose(cfg, x)
	if _, err := (linuxTarget{}).Deploy(context.Background(), cfg, b); err == nil {
		t.Error("an unknown type was accepted")
	}
}

func TestAContainersPathsAndPortsAreThoseOfTheHost(t *testing.T) {
	c := &dockerContainer{name: "hc", workDir: "/app", ports: map[string]string{"8443": "9443"},
		mounts: []struct{ src, dst string }{{"/srv/hc", "/app"}, {"/srv/hc-tls", "/app/tls"}}}
	for in, want := range map[string]string{"/app/tls/c.pem": "/srv/hc-tls/c.pem", "/app/main.py": "/srv/hc/main.py", "/app/tls": "/srv/hc-tls"} {
		if got, ok := c.hostPath(in); !ok || got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
	if _, ok := c.hostPath("/etc/ssl/c.pem"); ok {
		t.Error("a file in the image has no place on the host")
	}
	if _, ok := c.hostPath("/apple/c.pem"); ok {
		t.Error("/apple is not inside /app")
	}
	if c.hostPort("8443") != "9443" || c.hostPort("8000") != "8000" {
		t.Error("ports")
	}
	c.hostNetwork = true
	if c.hostPort("8443") != "8443" {
		t.Error("host network")
	}
}

func TestLinuxAContainerIsRestartedWithDocker(t *testing.T) {
	f, cfg := newFakeLinux(t)
	x := f.apache()
	x.Type, x.Unit, x.Ctl, x.Container, x.Where = "hypercorn", "", "", "hc-app", "Hypercorn container hc-app:"+x.Port
	f.choose(cfg, x)
	b, _ := realisticBundle(t)
	if msg, err := (linuxTarget{}).Deploy(context.Background(), cfg, b); err != nil || strings.Contains(msg, "not checked") {
		t.Fatalf("%q %v", msg, err)
	}
	if got := f.read("docker"); !strings.Contains(got, "restart hc-app") || f.read("systemctl") != "" {
		t.Errorf("docker %q systemctl %q", got, f.read("systemctl"))
	}
	// a container that does not come back: the old files go back, and it is restarted with them
	f.file("stopped", "", 0o600)
	n, _ := realisticBundle(t)
	if _, err := (linuxTarget{}).Deploy(context.Background(), cfg, n); err == nil || !strings.Contains(err.Error(), "not running after the restart") {
		t.Fatalf("err = %v", err)
	}
	if !strings.Contains(f.read("etc/web.pem"), string(b.CertPEM[:40])) {
		t.Error("the previous files were not put back")
	}
	for _, bad := range []binding{{Container: "a;b"}, {Container: "hc", Unit: "x"}, {Container: "hc", Type: "apache"}} {
		y := x
		y.Container, y.Unit = bad.Container, bad.Unit
		if bad.Type != "" {
			y.Type = bad.Type
		}
		f.choose(cfg, y)
		if _, err := (linuxTarget{}).Deploy(context.Background(), cfg, b); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	if as, err := writer("/a/b", []fileStat{{0o100600, "1000", "UNKNOWN"}, {0o040755, "0", "root"}, {0o040755, "0", "root"}}); err != nil || as != "#1000" {
		t.Errorf("a container's numeric owner: %q %v", as, err)
	}
}
