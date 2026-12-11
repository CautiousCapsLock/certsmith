package targets

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/CautiousCapsLock/certsmith/internal/plugin"
)

// TestRealLinuxServer runs against the machine that scripts/linux-target-server.sh prepared: real sshd,
// sudo, Apache and Tomcat. It changes that machine, so it only runs when asked to.
func TestRealLinuxServer(t *testing.T) {
	if os.Getenv("LINUX_TARGET_TEST") == "" {
		t.Skip("only on a machine prepared for it")
	}
	ctx := context.Background()
	lt := linuxTarget{}
	cfg := map[string]string{"host": "localhost", "user": "cs-web", "auth": "password", "password": "log in 1", "sudo": "password"}
	var hk *plugin.HostKeyError
	if _, err := lt.Test(ctx, cfg); !errors.As(err, &hk) {
		t.Fatalf("host key: %v", err)
	}
	cfg["pin_sha256"] = hk.Info.Fingerprint
	msg, err := lt.Test(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Log(msg)
	tick := func() []linuxRow {
		res, err := lt.Discover(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		f := res.(*linuxFound)
		var bs []*binding
		for _, r := range f.Rows {
			t.Logf("found %s %v %s %s %s", r.Where, r.Files, r.Subject, r.Expires, r.Why)
			if r.Value != nil {
				bs = append(bs, r.Value)
			}
		}
		t.Log(f.System, f.Notes)
		j, _ := json.Marshal(bs)
		cfg["bindings"] = string(j)
		if len(bs) != 7 {
			t.Fatalf("expected Apache, a Tomcat keystore, Tomcat PEM files, Gunicorn, Hypercorn, Hypercorn in Docker and the files of "+
				"Hypercorn started by its own code in Docker, found %d", len(bs))
		}
		prog := false
		for _, b := range bs {
			prog = prog || (b.Type == "files" && b.Container == "hc-prog" && b.Cert == "/srv/hcp/certs/server.crt" && b.Key == "/srv/hcp/certs/server.key" && b.Port == "8104")
		}
		if !prog {
			t.Fatal("the certificate files of hc-prog were not found as they are")
		}
		return f.Rows
	}
	rows := tick()
	owner := func() string {
		o, _ := exec.Command("sudo", "stat", "-c", "%n %U:%G %a", "/etc/ssl/cs/web.pem", "/etc/ssl/cs/web.key", "/etc/tomcat10/cs.p12", "/opt/cs/app.pem", "/opt/cs/app.key", "/etc/ssl/cs/gu.key", "/opt/pyapp/tls/hc.pem", "/opt/pyapp/tls/hc.key", "/srv/hcd/tls/c.pem", "/srv/hcd/tls/k.pem", "/srv/hcp/certs/server.crt", "/srv/hcp/certs/server.key").CombinedOutput()
		return string(o)
	}
	before := owner()
	for _, how := range []string{"password", "key"} {
		if how == "key" {
			priv, pub, _ := GenerateSSHKey("ci")
			c := exec.Command("sudo", "tee", "/home/cs-web/.ssh/authorized_keys")
			c.Stdin = strings.NewReader("restrict " + pub + "\n")
			if o, err := c.CombinedOutput(); err != nil {
				t.Fatal(string(o))
			}
			cfg["auth"], cfg["private_key"], cfg["sudo_password"] = "key", priv, cfg["password"]
		}
		b, _ := realisticBundle(t)
		msg, err := lt.Deploy(ctx, cfg, b)
		t.Log(how, msg, err)
		if err != nil || strings.Contains(msg, "not checked") {
			t.Fatalf("%s: %q %v", how, msg, err)
		}
		if after := owner(); after != before {
			t.Errorf("owners or modes changed:\n%s\n%s", before, after)
		}
	}

	// what goes wrong with sudo is said, and a wrong password is not offered again
	for want, change := range map[string]string{"did not accept the password": "password", "asks for a password": "none"} {
		c := map[string]string{}
		for k, v := range cfg {
			c[k] = v
		}
		c["sudo"], c["sudo_password"] = change, "wrong"
		if _, err := lt.Test(ctx, c); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q, got %v", want, err)
		}
	}

	// limited to the rules the dialog shows
	rules := ""
	for _, r := range rows {
		rules += strings.Join(r.Rules, "\n") + "\n"
	}
	set := func(text string) {
		c := exec.Command("sudo", "tee", "/etc/sudoers.d/cs-web")
		c.Stdin = strings.NewReader(text)
		if o, err := c.CombinedOutput(); err != nil {
			t.Fatal(string(o))
		}
		if o, err := exec.Command("sudo", "visudo", "-cf", "/etc/sudoers.d/cs-web").CombinedOutput(); err != nil {
			t.Fatalf("%s\n%s", o, text)
		}
	}
	set(rules)
	if msg, err := lt.Test(ctx, cfg); err != nil || !strings.Contains(msg, "limited") {
		t.Errorf("%q %v", msg, err)
	}
	b, _ := realisticBundle(t)
	if msg, err := lt.Deploy(ctx, cfg, b); err != nil {
		t.Fatalf("with the limited rules: %q %v\n%s", msg, err, rules)
	}
	h, err := dialSSH(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer h.close()
	if _, err := h.priv(ctx, "", nil, "cat", "--", "/etc/shadow"); err == nil || !strings.Contains(err.Error(), "does not let") {
		t.Errorf("the rules allow more than they should: %v", err)
	}
	set("cs-web ALL=(ALL) ALL\n")

	// a configuration that no longer passes: nothing changes
	if o, err := exec.Command("sudo", "sh", "-c", "echo Nonsense > /etc/apache2/conf-enabled/zz.conf").CombinedOutput(); err != nil {
		t.Fatal(string(o))
	}
	sum := func() string {
		o, _ := exec.Command("sudo", "sha256sum", "/etc/ssl/cs/web.pem", "/etc/ssl/cs/web.key").Output()
		return string(o)
	}
	was := sum()
	n, _ := realisticBundle(t)
	if _, err := lt.Deploy(ctx, cfg, n); err == nil || !strings.Contains(err.Error(), "put back as it was") || sum() != was {
		t.Errorf("not put back: %v", err)
	}
}
