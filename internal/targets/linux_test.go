package targets

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/CautiousCapsLock/certsmith/internal/plugin"
)

// fakeLinux is an SSH server that answers like the helper, with one HTTPS service behind it.
type fakeLinux struct {
	t        *testing.T
	addr     string
	hostKey  ssh.Signer
	web      net.Listener
	mu       sync.Mutex
	cert     *tls.Certificate // what the HTTPS service serves
	prev     *tls.Certificate
	commands []string
	payload  []byte
	list     string
	refuse   map[string]string // command -> error text
	ignore   bool              // install "works" but the service keeps its old certificate
	clientOK ssh.PublicKey
}

func tlsCert(t *testing.T, b *plugin.Bundle) *tls.Certificate {
	t.Helper()
	c, err := tls.X509KeyPair(b.FullChain, b.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return &c
}

func newFakeLinux(t *testing.T, clientKey string) *fakeLinux {
	t.Helper()
	cs, err := ssh.ParsePrivateKey([]byte(clientKey))
	if err != nil {
		t.Fatal(err)
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	hk, _ := ssh.NewSignerFromKey(priv)
	old, _ := realisticBundle(t)
	f := &fakeLinux{t: t, hostKey: hk, cert: tlsCert(t, old), refuse: map[string]string{}, clientOK: cs.PublicKey()}
	f.web, err = tls.Listen("tcp", "127.0.0.1:0", &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.cert, nil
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
	_, port, _ := net.SplitHostPort(f.web.Addr().String())
	f.list = "certsmith-install 1\nweb\tapache\tapache2\t" + port + "\tfw.lab.example\tDec 12 10:00:00 2026 GMT\nold\terror\n"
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
	return f
}

func (f *fakeLinux) serve(c net.Conn) {
	conf := &ssh.ServerConfig{PublicKeyCallback: func(m ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if m.User() != sshAccount || !bytes.Equal(k.Marshal(), f.clientOK.Marshal()) {
			return nil, errors.New("no")
		}
		return nil, nil
	}}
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
				in, _ := io.ReadAll(ch)
				out, msg := f.handle(p.Command, in)
				_, _ = io.WriteString(ch, out)
				st := uint32(0)
				if msg != "" {
					st = 1
					fmt.Fprintln(ch.Stderr(), "certsmith-install: "+msg)
				}
				_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ S uint32 }{st}))
				ch.Close()
			}
		}()
	}
}

func (f *fakeLinux) handle(cmd string, in []byte) (string, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.commands = append(f.commands, cmd)
	if m := f.refuse[cmd]; m != "" {
		return "", m
	}
	switch {
	case cmd == "list":
		return f.list, ""
	case strings.HasPrefix(cmd, "install "):
		f.payload = in
		f.prev = f.cert
		if !f.ignore {
			var certs []byte
			for rest := in; ; {
				var b *pem.Block
				if b, rest = pem.Decode(rest); b == nil {
					break
				}
				if b.Type == "CERTIFICATE" {
					certs = append(certs, pem.EncodeToMemory(b)...)
				}
			}
			c, err := tls.X509KeyPair(certs, in)
			if err != nil {
				return "", err.Error()
			}
			f.cert = &c
		}
		return "installed", ""
	case strings.HasPrefix(cmd, "rollback "):
		f.cert = f.prev
		return "rolled back", ""
	}
	return "", "not allowed"
}

func (f *fakeLinux) ran() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.commands, ",")
}

func linuxSetup(t *testing.T) (*fakeLinux, map[string]string) {
	t.Helper()
	w, r := linuxServeWait, linuxServeRetry
	linuxServeWait, linuxServeRetry = 300*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { linuxServeWait, linuxServeRetry = w, r })
	priv, _, err := GenerateSSHKey("certsmith")
	if err != nil {
		t.Fatal(err)
	}
	f := newFakeLinux(t, priv)
	cfg := map[string]string{"host": f.addr, "private_key": priv, "services": "web"}
	var hk *plugin.HostKeyError
	if _, err := (linuxTarget{}).Test(context.Background(), cfg); !errors.As(err, &hk) {
		t.Fatalf("a first connection must ask about the host key, got %v", err)
	}
	if len(f.commands) != 0 {
		t.Fatal("nothing may be run on a server that is not trusted")
	}
	if hk.Info.Display != ssh.FingerprintSHA256(f.hostKey.PublicKey()) {
		t.Fatalf("the prompt must show the key that was offered: %+v", hk.Info)
	}
	cfg["pin_sha256"] = hk.Info.Fingerprint
	return f, cfg
}

func TestLinuxDeployInstallsAndChecksWhatIsServed(t *testing.T) {
	f, cfg := linuxSetup(t)
	b, _ := realisticBundle(t)
	tr, dt := plugin.NewTrace("test"), plugin.NewTrace("deploy")
	msg, err := (linuxTarget{}).Test(plugin.WithTrace(context.Background(), tr), cfg)
	if err != nil || !strings.Contains(msg, "web (apache, port") {
		t.Fatalf("%q %v", msg, err)
	}
	if msg, err = (linuxTarget{}).Deploy(plugin.WithTrace(context.Background(), dt), cfg, b); err != nil || !strings.Contains(msg, "web") {
		t.Fatalf("%q %v", msg, err)
	}
	if got := f.ran(); got != "list,list,install web" {
		t.Fatalf("ran %s", got)
	}
	if n := bytes.Count(f.payload, []byte("PRIVATE KEY-----")); n != 2 {
		t.Fatalf("one key should have been sent: %d", n)
	}
	// what was run is recorded and documented; what was sent is not recorded
	for op, calls := range map[string]*plugin.Trace{"test": tr, "deploy": dt} {
		for _, c := range calls.Calls() {
			if !docMatches((linuxTarget{}).Descriptor().Calls, op, c) || c.Proto != "ssh" || c.Failed {
				t.Errorf("%s: undocumented or wrong: %+v", op, c)
			}
			if s := fmt.Sprintf("%+v", c); strings.Contains(s, "BEGIN") {
				t.Errorf("the key was recorded: %s", s)
			}
		}
	}
}

func TestLinuxGoesBackWhenTheServiceKeepsServingTheOldCertificate(t *testing.T) {
	f, cfg := linuxSetup(t)
	f.ignore = true
	b, _ := realisticBundle(t)
	_, err := (linuxTarget{}).Deploy(context.Background(), cfg, b)
	if err == nil || !strings.Contains(err.Error(), "still serves another certificate") || !strings.Contains(err.Error(), "put back as it was") {
		t.Fatalf("err = %v", err)
	}
	if !strings.HasSuffix(f.ran(), "install web,rollback web") {
		t.Fatalf("ran %s", f.ran())
	}
}

func TestLinuxALaterFailurePutsEarlierServicesBack(t *testing.T) {
	f, cfg := linuxSetup(t)
	f.list += strings.Replace(strings.Split(f.list, "\n")[1], "web", "app", 1) + "\n"
	f.refuse["install app"] = "tomcat10 did not accept the certificate, and the previous files were put back"
	cfg["services"] = "web\napp"
	b, _ := realisticBundle(t)
	_, err := (linuxTarget{}).Deploy(context.Background(), cfg, b)
	if err == nil || !strings.Contains(err.Error(), "app: tomcat10 did not accept") || !strings.Contains(err.Error(), "web was put back") {
		t.Fatalf("err = %v", err)
	}
	if !strings.HasSuffix(f.ran(), "install web,install app,rollback web") {
		t.Fatalf("ran %s", f.ran())
	}
}

func TestLinuxRefusesBeforeChangingAnything(t *testing.T) {
	f, cfg := linuxSetup(t)
	b, _ := realisticBundle(t)
	for services, want := range map[string]string{
		"web\nnope": "not approved", "old": "not safe to replace", "web; id": "not a service id", "../x": "not a service id", "": "no services",
	} {
		cfg["services"] = services
		if _, err := (linuxTarget{}).Deploy(context.Background(), cfg, b); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: err = %v", services, err)
		}
	}
	if strings.Contains(f.ran(), "install") {
		t.Fatalf("ran %s", f.ran())
	}
}

func TestLinuxAChangedHostKeyIsRefused(t *testing.T) {
	f, cfg := linuxSetup(t)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	f.mu.Lock()
	f.hostKey, _ = ssh.NewSignerFromKey(priv)
	f.mu.Unlock()
	b, _ := realisticBundle(t)
	var hk *plugin.HostKeyError
	if _, err := (linuxTarget{}).Deploy(context.Background(), cfg, b); !errors.As(err, &hk) || len(f.commands) != 0 {
		t.Fatalf("err = %v, ran %s", err, f.ran())
	}
	// a certificate CertSmith deployed is not an SSH identity
	cfg["_trusted_sha256"] = hk.Info.Fingerprint
	if _, err := (linuxTarget{}).Test(context.Background(), cfg); !errors.As(err, &hk) {
		t.Fatalf("err = %v", err)
	}
}

func TestLinuxAnUnknownKeyIsExplained(t *testing.T) {
	f, cfg := linuxSetup(t)
	priv, _, _ := GenerateSSHKey("other")
	cfg["private_key"] = priv
	if _, err := (linuxTarget{}).Test(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "does not accept this key") {
		t.Fatalf("err = %v", err)
	}
	if len(f.commands) != 0 {
		t.Fatal(f.ran())
	}
}

func TestLinuxAServiceThatCannotBeReachedIsInstalledAndSaidSo(t *testing.T) {
	f, cfg := linuxSetup(t)
	f.web.Close()
	b, _ := realisticBundle(t)
	msg, err := (linuxTarget{}).Deploy(context.Background(), cfg, b)
	if err != nil || !strings.Contains(msg, "not checked") {
		t.Fatalf("%q %v", msg, err)
	}
}
