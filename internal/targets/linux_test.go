package targets

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	pkcs12 "software.sslmate.com/src/go-pkcs12"

	"github.com/CautiousCapsLock/certsmith/internal/plugin"
)

// fakeLinux is an SSH server that really runs the commands it is sent, in a shell whose sudo, stat and
// systemctl are scripts. Its HTTPS service reads its files again when systemctl is called.
type fakeLinux struct {
	t          *testing.T
	dir, addr  string
	mu         sync.Mutex
	hostKey    ssh.Signer
	clientKey  ssh.PublicKey
	password   string
	lines      []string // every command line it was sent
	web        net.Listener
	served     *tls.Certificate
	stuck      bool // reloading changes nothing
	cert, key  string
	oldC, oldK []byte
}

const fakeSudo = `#!/bin/sh
D="$(dirname "$0")/.."
n= s=
while [ $# -gt 0 ]; do
  case $1 in
    -n) n=1; shift ;; -S) s=1; shift ;; -k) shift ;; -p) P=$2; shift 2 ;; -u) echo "$2" >> "$D/runas"; shift 2 ;; --) shift; break ;; *) exit 9 ;;
  esac
done
[ ! -f "$D/deny-$1" ] || { echo "Sorry, user web is not allowed to execute that" >&2; exit 1; }
if [ -f "$D/sudo-password" ]; then
  [ -z "$n" ] || { echo "sudo: a password is required" >&2; exit 1; }
  for i in 1 2 3; do
    printf '%s' "$P" >&2
    IFS= read -r got || exit 1
    echo x >> "$D/asked"
    [ "$got" = "$(cat "$D/sudo-password")" ] && { exec "$@"; }
    echo "Sorry, try again." >&2
  done
  exit 1
fi
exec "$@"
`

func tlsCert(t *testing.T, b *plugin.Bundle) *tls.Certificate {
	t.Helper()
	c, err := tls.X509KeyPair(b.FullChain, b.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return &c
}

func newFakeLinux(t *testing.T) (*fakeLinux, map[string]string) {
	t.Helper()
	w, r := linuxServeWait, linuxServeRetry
	linuxServeWait, linuxServeRetry = 400*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { linuxServeWait, linuxServeRetry = w, r })
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	priv, pub, err := GenerateSSHKey("certsmith")
	if err != nil {
		t.Fatal(err)
	}
	ck, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(pub))
	_, hp, _ := ed25519.GenerateKey(rand.Reader)
	hk, _ := ssh.NewSignerFromKey(hp)
	old, _ := realisticBundle(t)
	f := &fakeLinux{t: t, dir: dir, hostKey: hk, clientKey: ck, password: "login pass", served: tlsCert(t, old),
		cert: dir + "/etc/web.pem", key: dir + "/etc/web.key", oldC: old.FullChain, oldK: old.KeyPEM}
	f.file("bin/sudo", fakeSudo, 0o755)
	f.file("bin/apache2ctl", "#!/bin/sh\n[ ! -f \"$(dirname \"$0\")/../badconf\" ] || { echo 'Syntax error' >&2; exit 1; }\n", 0o755)
	f.file("bin/docker", "#!/bin/sh\necho \"$*\" >> \"$(dirname \"$0\")/../docker\"\ncase $1 in inspect) [ -f \"$(dirname \"$0\")/../stopped\" ] && echo false || echo true ;; esac\n", 0o755)
	f.file("bin/systemctl", "#!/bin/sh\necho \"$*\" >> \"$(dirname \"$0\")/../systemctl\"\n[ ! -f \"$(dirname \"$0\")/../fail-$1\" ]\n", 0o755)
	if o, err := exec.Command("stat", "-c", "%f", "/").CombinedOutput(); err != nil { // not GNU or busybox (a Mac)
		_ = o
		f.file("bin/stat", "#!/bin/sh\nshift 3\nexec /usr/bin/stat -f '%Xp/%u/%Su' \"$@\"\n", 0o755)
	}
	f.file("etc/web.pem", string(old.FullChain), 0o644)
	f.file("etc/web.key", string(old.KeyPEM), 0o640)
	f.web, err = tls.Listen("tcp", "127.0.0.1:0", &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.served, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.web.Close() })
	go func() {
		for {
			c, err := f.web.Accept()
			if err != nil {
				return
			}
			go func() { _ = c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	f.addr = ln.Addr().String()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	cfg := map[string]string{"host": f.addr, "user": "web", "auth": "key", "private_key": priv, "sudo": "none"}
	f.choose(cfg, f.apache())
	var hke *plugin.HostKeyError
	if _, err := (linuxTarget{}).Test(context.Background(), cfg); !errors.As(err, &hke) {
		t.Fatalf("a first connection must ask about the host key, got %v", err)
	}
	if len(f.lines) != 0 {
		t.Fatal("nothing may be run on a server that is not trusted")
	}
	cfg["pin_sha256"] = hke.Info.Fingerprint
	return f, cfg
}

func (f *fakeLinux) apache() binding {
	_, port, _ := net.SplitHostPort(f.web.Addr().String())
	return binding{ID: "a", Type: "apache", Unit: "apache2", Ctl: "apache2ctl", Where: "Apache www:" + port, Port: port, Name: "fw.lab.example", Cert: f.cert, Key: f.key}
}

func (f *fakeLinux) choose(cfg map[string]string, bs ...binding) {
	j, _ := json.Marshal(bs)
	cfg["bindings"] = string(j)
}

func (f *fakeLinux) file(name, text string, mode os.FileMode) {
	f.t.Helper()
	p := f.dir + "/" + name
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(text), mode); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fakeLinux) read(name string) string {
	b, _ := os.ReadFile(f.dir + "/" + name)
	return string(b)
}

func (f *fakeLinux) unchanged(t *testing.T) {
	t.Helper()
	if f.read("etc/web.pem") != string(f.oldC) || f.read("etc/web.key") != string(f.oldK) {
		t.Error("the previous files are not back")
	}
}

func (f *fakeLinux) serve(c net.Conn) {
	conf := &ssh.ServerConfig{
		PublicKeyCallback: func(m ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if !bytes.Equal(k.Marshal(), f.clientKey.Marshal()) {
				return nil, errors.New("no")
			}
			return nil, nil
		},
		KeyboardInteractiveCallback: func(_ ssh.ConnMetadata, ask ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			a, err := ask("", "", []string{"Password: "}, []bool{false})
			if err != nil || len(a) != 1 || a[0] != f.password {
				return nil, errors.New("no")
			}
			return nil, nil
		},
	}
	f.mu.Lock()
	conf.AddHostKey(f.hostKey)
	f.mu.Unlock()
	_, chans, reqs, err := ssh.NewServerConn(c, conf)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		ch, rs, err := nc.Accept()
		if err != nil {
			return
		}
		go func() {
			for r := range rs {
				_ = r.Reply(r.Type == "exec", nil)
				if r.Type != "exec" {
					continue
				}
				var p struct{ Command string }
				_ = ssh.Unmarshal(r.Payload, &p)
				f.mu.Lock()
				f.lines = append(f.lines, p.Command)
				f.mu.Unlock()
				go func() {
					cmd := exec.Command("/bin/sh", "-c", p.Command)
					cmd.Env = append(os.Environ(), "PATH="+f.dir+"/bin:"+os.Getenv("PATH"))
					in, _ := cmd.StdinPipe()
					cmd.Stdout, cmd.Stderr = ch, ch.Stderr()
					st := uint32(0)
					if cmd.Start() == nil {
						go func() { _, _ = io.Copy(in, ch); in.Close() }()
						if cmd.Wait() != nil {
							st = uint32(max(cmd.ProcessState.ExitCode(), 1))
						}
					}
					if (strings.Contains(p.Command, "systemctl re") || strings.Contains(p.Command, "docker restart")) && st == 0 && !f.stuck {
						if k, err := tls.LoadX509KeyPair(f.cert, f.key); err == nil {
							f.mu.Lock()
							f.served = &k
							f.mu.Unlock()
						}
					}
					_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ S uint32 }{st}))
					ch.Close()
				}()
			}
		}()
	}
}

func (f *fakeLinux) sent() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.lines, "\n")
}

func TestLinuxDeploysWithEveryWayToSignInAndSudo(t *testing.T) {
	for name, c := range map[string]struct {
		auth, sudo, sudoPass, serverWants string
	}{
		"key and free sudo":      {"key", "none", "", ""},
		"key and sudo password":  {"key", "password", "s3cret 'q\" $x", "s3cret 'q\" $x"},
		"password used for both": {"password", "password", "", "login pass"},
		"two passwords":          {"password", "password", "other", "other"},
		"the account is root":    {"key", "root", "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			f, cfg := newFakeLinux(t)
			if c.serverWants != "" {
				f.file("sudo-password", c.serverWants, 0o600)
			}
			f.file("bin/runuser", "#!/bin/sh\nshift 3\nexec \"$@\"\n", 0o755)
			cfg["auth"], cfg["sudo"], cfg["sudo_password"], cfg["password"] = c.auth, c.sudo, c.sudoPass, f.password
			if c.auth == "password" {
				delete(cfg, "private_key")
			}
			b, _ := realisticBundle(t)
			if msg, err := (linuxTarget{}).Test(context.Background(), cfg); err != nil || !strings.Contains(msg, "sudo works") {
				t.Fatalf("%q %v", msg, err)
			}
			tr := plugin.NewTrace("deploy")
			msg, err := (linuxTarget{}).Deploy(plugin.WithTrace(context.Background(), tr), cfg, b)
			if err != nil || !strings.Contains(msg, "Apache www") || strings.Contains(msg, "not checked") {
				t.Fatalf("%q %v", msg, err)
			}
			if !strings.Contains(f.read("etc/web.pem"), string(bytes.TrimSpace(b.FullChain))) || strings.TrimSpace(f.read("etc/web.key")) != strings.TrimSpace(string(b.KeyPEM)) {
				t.Error("the files do not hold exactly the certificate and key")
			}
			if st, _ := os.Stat(f.key); st.Mode().Perm() != 0o640 {
				t.Errorf("the key's mode became %v", st.Mode())
			}
			if ls, _ := os.ReadDir(f.dir + "/etc"); len(ls) != 2 {
				t.Errorf("something was left on the server: %v", ls)
			}
			// no secret in a command line or in the record, and everything recorded is documented
			secrets := []string{"BEGIN", "login pass"}
			if c.serverWants != "" {
				secrets = append(secrets, c.serverWants)
			}
			var rec string
			for _, call := range tr.Calls() {
				rec += fmt.Sprintf("%+v\n", call)
				if !docMatches((linuxTarget{}).Descriptor().Calls, "deploy", call) {
					t.Errorf("not documented: %s %s", call.Method, call.Path)
				}
			}
			for _, s := range secrets {
				if strings.Contains(f.sent(), s) || strings.Contains(rec, s) {
					t.Errorf("%q is in a command line or the record", s)
				}
			}
		})
	}
}

func TestLinuxAWrongSudoPasswordIsOfferedOnce(t *testing.T) {
	f, cfg := newFakeLinux(t)
	f.file("sudo-password", "right", 0o600)
	cfg["sudo"], cfg["sudo_password"] = "password", "wrong"
	b, _ := realisticBundle(t)
	_, err := (linuxTarget{}).Deploy(context.Background(), cfg, b)
	if err == nil || !strings.Contains(err.Error(), "did not accept the password") {
		t.Fatalf("err = %v", err)
	}
	if n := strings.Count(f.read("asked"), "x"); n != 1 {
		t.Errorf("offered %d times", n)
	}
	f.unchanged(t)
	cfg["sudo"] = "none"
	if _, err := (linuxTarget{}).Test(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "asks for a password") {
		t.Errorf("err = %v", err)
	}
}

func TestLinuxGoesBack(t *testing.T) {
	for name, c := range map[string]struct {
		spoil func(*fakeLinux)
		want  string
	}{
		"configuration test fails": {func(f *fakeLinux) { f.file("badconf", "", 0o600) }, "nothing was reloaded"},
		"reload fails":             {func(f *fakeLinux) { f.file("fail-reload", "", 0o600) }, "NOT running properly"},
		"service stops":            {func(f *fakeLinux) { f.file("fail-is-active", "", 0o600) }, "is not running after"},
		"still serves the old one": {func(f *fakeLinux) { f.stuck = true }, "still serves another certificate"},
		"the second file is refused": {func(f *fakeLinux) {
			f.file("bin/tee", "#!/bin/sh\ncase $2 in *.pem) [ -f \"$(dirname \"$0\")/once\" ] || { : > \"$(dirname \"$0\")/once\"; : > \"$2\"; echo full >&2; exit 1; } ;; esac\ncat > \"$2\"\n", 0o755)
		}, "full"},
		"sudo refuses the reload only": {func(f *fakeLinux) { f.file("deny-systemctl", "", 0o600) }, "does not let web run this"},
	} {
		t.Run(name, func(t *testing.T) {
			f, cfg := newFakeLinux(t)
			c.spoil(f)
			b, _ := realisticBundle(t)
			_, err := (linuxTarget{}).Deploy(context.Background(), cfg, b)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v", err)
			}
			f.unchanged(t)
		})
	}
}

func TestLinuxGoesBackWhenTheDeploymentRunsOutOfTime(t *testing.T) {
	f, cfg := newFakeLinux(t)
	f.stuck = true
	linuxServeWait = time.Minute
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	b, _ := realisticBundle(t)
	if _, err := (linuxTarget{}).Deploy(ctx, cfg, b); err == nil || !strings.Contains(err.Error(), "put back as it was") {
		t.Fatalf("err = %v", err)
	}
	f.unchanged(t)
}

func TestLinuxALaterServiceFailingPutsTheEarlierOneBack(t *testing.T) {
	f, cfg := newFakeLinux(t)
	f.file("etc/app.pem", "old", 0o644)
	f.file("etc/app.key", "old", 0o600)
	app := binding{ID: "t", Type: "tomcat", Unit: "tomcat10", Where: "Tomcat", Port: f.apache().Port, Cert: f.dir + "/etc/app.pem", Key: f.dir + "/etc/app.key"}
	f.file("fail-restart", "", 0o600)
	f.choose(cfg, f.apache(), app)
	b, _ := realisticBundle(t)
	_, err := (linuxTarget{}).Deploy(context.Background(), cfg, b)
	if err == nil || !strings.Contains(err.Error(), "apache2 was put back") {
		t.Fatalf("err = %v", err)
	}
	f.unchanged(t)
	if f.read("etc/app.pem") != "old" {
		t.Error("tomcat's file is not back")
	}
}

func TestLinuxRefusesWhatWasNotFoundOnTheServer(t *testing.T) {
	f, cfg := newFakeLinux(t)
	b, _ := realisticBundle(t)
	try := func(name string, change func(*binding)) {
		x := f.apache()
		change(&x)
		f.choose(cfg, x)
		if _, err := (linuxTarget{}).Deploy(context.Background(), cfg, b); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	for _, p := range []string{"relative", "/etc/../x", "/a b", "/a;id", "/a$(id)", "/a'b", "/a\nb", "-x", "/", "/a//b"} {
		try("path "+p, func(x *binding) { x.Cert = p })
	}
	for _, u := range []string{"", "-f", "a b", "a;id", "$(id)"} {
		try("unit "+u, func(x *binding) { x.Unit = u })
	}
	try("a program of one's own", func(x *binding) { x.Ctl = "sh" })
	try("a type", func(x *binding) { x.Type = "nginx" })
	try("a port", func(x *binding) { x.Port = "443;id" })
	try("one file twice", func(x *binding) { x.Chain = x.Cert })
	if f.sent() != "" {
		t.Fatalf("something was run: %s", f.sent())
	}
	link := f.dir + "/etc/link.pem"
	_ = os.Symlink(f.cert, link)
	try("a link", func(x *binding) { x.Cert = link })
	f.unchanged(t)
}

func TestLinuxWhoAFileIsWrittenAs(t *testing.T) {
	const reg, dir, lnk = 0o100640, 0o040755, 0o120777
	root, tom := fileStat{reg, "0", "root"}, fileStat{reg, "998", "tomcat"}
	rd, td := fileStat{dir, "0", "root"}, fileStat{dir, "998", "tomcat"}
	for name, c := range map[string]struct {
		st   []fileStat
		as   string
		fail bool
	}{
		"root's, in root's directories":      {[]fileStat{root, rd, rd}, "", false},
		"tomcat's, in tomcat's directory":    {[]fileStat{tom, td, rd}, "tomcat", false},
		"root's, in tomcat's directory":      {[]fileStat{root, td, rd}, "", true},
		"root's, in a group-writable one":    {[]fileStat{root, {0o040775, "0", "root"}, rd}, "", true},
		"root's, in a world-writable one":    {[]fileStat{root, {0o041777, "0", "root"}, rd}, "", true},
		"root's, higher up one others own":   {[]fileStat{root, rd, td, rd}, "", true},
		"a link":                             {[]fileStat{{lnk, "0", "root"}, rd}, "", true},
		"through a link":                     {[]fileStat{tom, {lnk, "0", "root"}, rd}, "", true},
		"a directory":                        {[]fileStat{rd, rd}, "", true},
		"an owner that looks like an option": {[]fileStat{{reg, "5", "-x"}, rd}, "", true},
	} {
		as, err := writer("/a/b/c", c.st)
		if (err != nil) != c.fail || as != c.as {
			t.Errorf("%s: %q %v", name, as, err)
		}
	}
}

func TestLinuxAChangedHostKeyIsRefused(t *testing.T) {
	f, cfg := newFakeLinux(t)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	f.mu.Lock()
	f.hostKey, _ = ssh.NewSignerFromKey(priv)
	f.mu.Unlock()
	b, _ := realisticBundle(t)
	var hk *plugin.HostKeyError
	if _, err := (linuxTarget{}).Deploy(context.Background(), cfg, b); !errors.As(err, &hk) || f.sent() != "" {
		t.Fatalf("err = %v", err)
	}
	cfg["_trusted_sha256"] = hk.Info.Fingerprint // a certificate CertSmith deployed is not an SSH identity
	if _, err := (linuxTarget{}).Test(context.Background(), cfg); !errors.As(err, &hk) {
		t.Fatalf("err = %v", err)
	}
}

func TestLinuxSignInFailuresAreExplained(t *testing.T) {
	_, cfg := newFakeLinux(t)
	for want, change := range map[string]map[string]string{
		"does not accept this key":      {"private_key": func() string { p, _, _ := GenerateSSHKey("x"); return p }()},
		"does not accept this password": {"auth": "password", "password": "wrong"},
		"private key is required":       {"private_key": ""},
		"cannot be read":                {"private_key": "rubbish"},
		"sudo password is required":     {"sudo": "password"},
		"account is required":           {"user": ""},
	} {
		c := map[string]string{}
		for k, v := range cfg {
			c[k] = v
		}
		for k, v := range change {
			c[k] = v
		}
		if _, err := (linuxTarget{}).Test(context.Background(), c); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q, got %v", want, err)
		}
	}
}

func TestLinuxTomcatKeystores(t *testing.T) {
	for _, alias := range []string{"", "tomcat"} {
		t.Run("alias "+alias, func(t *testing.T) {
			if _, err := exec.LookPath("openssl"); alias != "" && err != nil {
				t.Skip("no openssl")
			}
			f, cfg := newFakeLinux(t)
			f.web.Close() // nothing to check: what is written is looked at here
			f.file("etc/ks", "oldstore", 0o640)
			f.file("etc/server.xml", `<Server><Service><Connector port="8443" SSLEnabled="true"><SSLHostConfig><Certificate certificateKeystoreFile="`+f.dir+`/etc/ks" certificateKeystorePassword="p&amp;w 'x" certificateKeyAlias="`+alias+`"/></SSLHostConfig></Connector></Service></Server>`, 0o640)
			x := binding{ID: "k", Type: "tomcat", Unit: "tomcat10", Where: "Tomcat", Port: "8443", Keystore: f.dir + "/etc/ks", Alias: alias, ServerXML: f.dir + "/etc/server.xml", Connector: 1}
			f.choose(cfg, x)
			b, _ := realisticBundle(t)
			msg, err := (linuxTarget{}).Deploy(context.Background(), cfg, b)
			if err != nil || !strings.Contains(msg, "not checked") {
				t.Fatalf("%q %v", msg, err)
			}
			_, leaf, chain, err := pkcs12.DecodeChain([]byte(f.read("etc/ks")), "p&w 'x")
			if err != nil || !bytes.Equal(leaf.Raw, b.Leaf.Raw) || len(chain) == 0 {
				t.Fatalf("keystore: %v, chain %d", err, len(chain))
			}
			if !strings.Contains(f.read("systemctl"), "restart tomcat10") {
				t.Error("tomcat was not restarted")
			}
			if strings.Contains(f.sent(), "p&w") {
				t.Error("the keystore's password was in a command line")
			}
			// server.xml changed since it was ticked
			x.Port = "9443"
			f.choose(cfg, x)
			if _, err := (linuxTarget{}).Deploy(context.Background(), cfg, b); err == nil || !strings.Contains(err.Error(), "has changed") {
				t.Errorf("err = %v", err)
			}
		})
	}
}

func TestApacheConfigurationIsRead(t *testing.T) {
	text := `/etc/apache2/sites-enabled/a.conf:<VirtualHost *:443>
/etc/apache2/sites-enabled/a.conf:    ServerName www.example.com:443
/etc/apache2/sites-enabled/a.conf:    SSLCertificateFile "/etc/ssl/a.pem"
/etc/apache2/sites-enabled/a.conf:    SSLCertificateKeyFile /etc/ssl/a.key
/etc/apache2/sites-enabled/a.conf:</VirtualHost>
/etc/apache2/sites-enabled/a.conf:<VirtualHost *:80>
/etc/apache2/sites-enabled/a.conf:    ServerName www.example.com
/etc/apache2/sites-enabled/a.conf:</VirtualHost>
/etc/apache2/sites-enabled/a.conf:<virtualhost [2001:db8::1]:8443>
/etc/apache2/sites-enabled/a.conf:    sslcertificatefile /etc/ssl/b.pem
/etc/apache2/sites-enabled/a.conf:    SSLCertificateChainFile /etc/ssl/b.chain
/etc/apache2/sites-enabled/a.conf:</virtualhost>
/etc/apache2/sites-enabled/c.conf:    SSLCertificateFile /etc/${X}/c.pem
`
	bs, notes := apacheBindings([]byte(text), "apache2", "apache2ctl")
	if len(bs) != 2 || len(notes) != 1 {
		t.Fatalf("%+v %v", bs, notes)
	}
	a, b := bs[0], bs[1]
	if a.Name != "www.example.com" || a.Port != "443" || a.Cert != "/etc/ssl/a.pem" || a.Key != "/etc/ssl/a.key" || a.Chain != "" {
		t.Errorf("%+v", a)
	}
	if b.Name != "" || b.Port != "8443" || b.Key != "" || b.Chain != "/etc/ssl/b.chain" {
		t.Errorf("%+v", b)
	}
}

func TestTomcatConfigurationIsRead(t *testing.T) {
	cs, err := tomcatConnectors([]byte(`<?xml version="1.0" encoding="ISO-8859-1"?><Server><!-- <Connector port="1" SSLEnabled="true" keystoreFile="x"/> -->
<Connector port="8080"/>
<Connector port="8443" SSLEnabled="true"><SSLHostConfig hostName="app.example.com"><Certificate certificateFile="conf/c.pem" certificateKeyFile="conf/k.pem" certificateChainFile="conf/ch.pem"/></SSLHostConfig></Connector>
<Connector port="9443" SSLEnabled="true" keystoreFile="${catalina.base}/conf/ks" keystorePass="pw" keyAlias="me" keystoreType="JKS"/>
<Connector port="9444" SSLEnabled="true" keystoreFile="/ks" keystorePass="${secret}"/>
<Connector port="9445" SSLEnabled="true" keystoreFile="/ks" keystoreType="BKS"/>
</Server>`))
	if err != nil || len(cs) != 4 {
		t.Fatalf("%+v %v", cs, err)
	}
	a, k := cs[0].binding("/opt/tomcat", "/opt/tomcat/conf/server.xml", 1), cs[1].binding("/opt/tomcat", "/opt/tomcat/conf/server.xml", 2)
	if a.Cert != "/opt/tomcat/conf/c.pem" || a.Key != "/opt/tomcat/conf/k.pem" || a.Chain != "/opt/tomcat/conf/ch.pem" || a.Name != "app.example.com" || a.Keystore != "" {
		t.Errorf("%+v", a)
	}
	if k.Keystore != "/opt/tomcat/conf/ks" || k.Alias != "me" || cs[1].password != "pw" || cs[1].unusable() != "" {
		t.Errorf("%+v", k)
	}
	if cs[2].unusable() == "" || cs[3].unusable() == "" {
		t.Error("a password that is not there, or an unknown type, must be refused")
	}
}

func TestLinuxSudoRulesHaveNoWildcards(t *testing.T) {
	h := &sshHost{user: "web", sudo: "none"}
	if got := h.sudoRule("(tomcat) tee -- /opt/t/c.pem", map[string]string{"tee": "/usr/bin/tee"}); got != "web ALL=(tomcat) NOPASSWD: /usr/bin/tee -- /opt/t/c.pem" {
		t.Error(got)
	}
}
