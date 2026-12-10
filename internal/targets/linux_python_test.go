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
