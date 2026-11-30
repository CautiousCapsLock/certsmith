package targets

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/CautiousCapsLock/certsmith/internal/plugin"
)

func init() { plugin.RegisterTarget(linuxTarget{}) }

// linuxTarget replaces the certificate of services on a Linux server (Apache, Tomcat) over SSH. It has
// no shell there: its key is tied to the certsmith-install helper, which accepts "list", "install ID" and
// "rollback ID", for services the server's administrator approved on the server.
type linuxTarget struct{}

// sshAccount is the account the helper's setup makes.
const sshAccount = "certsmith-ssh"

// How long a service may take to serve the new certificate after it was reloaded or restarted.
var (
	linuxServeWait  = 75 * time.Second
	linuxServeRetry = 3 * time.Second
)

func (linuxTarget) Descriptor() plugin.Descriptor {
	fields := connFields("22", "e.g. web1.lab.example")
	fields = append(fields,
		plugin.Field{Key: "user", Label: "Account", Type: "text", Default: sshAccount, Advanced: true,
			Help: "The account the helper's setup makes on the server."},
		plugin.Field{Key: "private_key", Label: "SSH private key", Type: "password", Required: true, Secret: true,
			Help: "Press Generate key: CertSmith makes the key and shows the command to run on the server. The private key never leaves CertSmith."},
		plugin.Field{Key: "services", Label: "Services", Type: "textarea", Required: true,
			Help: "The services to give this certificate to, one per line, by the id they were approved with on the server. Test connection lists them."},
		plugin.Field{Key: "verify", Label: "Verify addresses", Type: "textarea", NoRedeploy: true,
			Help: "host:port endpoints to check regularly, one per line, e.g. web1.lab.example:443."},
		plugin.Field{Key: "pin_sha256", Type: "hidden", NoRedeploy: true},
	)
	return plugin.Descriptor{
		Kind:   "linux",
		Vendor: "Linux server",
		Label:  "Apache and Tomcat (over SSH)",
		Help: "Replaces the certificate files of services on a Linux server and reloads Apache or restarts Tomcat. " +
			"The server's administrator installs a small helper once and approves each service there; CertSmith can do nothing else on the server.",
		Fields: fields,
		Calls: []plugin.CallDoc{
			{Op: "test", Method: "SSH", Path: "list", Purpose: "Reads which services the server's administrator has approved. Changes nothing."},
			{Op: "deploy", Method: "SSH", Path: "list", Purpose: "Checks that every chosen service is approved before anything is changed."},
			{Op: "deploy", Method: "SSH", Path: "install <id>", Changes: true,
				Purpose: "Sends the certificate and key. The helper keeps the previous files, replaces them, tests Apache's configuration, then reloads Apache or restarts Tomcat. If any of that fails it puts the previous files back."},
			{Op: "deploy", Method: "SSH", Path: "rollback <id>", When: "the service does not serve the new certificate afterwards, or a later service failed", Changes: true,
				Purpose: "Puts the previous files back and reloads or restarts the service."},
		},
	}
}

// ---- SSH ---------------------------------------------------------------------------------------

// GenerateSSHKey makes the key pair for a Linux target: the private key in OpenSSH form, and the line
// for the server.
func GenerateSSHKey(comment string) (private, public string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	block, err := ssh.MarshalPrivateKey(priv, comment)
	if err != nil {
		return "", "", err
	}
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", "", err
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp)))
	return string(pem.EncodeToMemory(block)), line + " " + comment, nil
}

// hostKeyCallback accepts exactly the pinned key. Anything else, a first connection included, is
// refused with the key that was offered, for the user to decide about.
func hostKeyCallback(addr, pin string) ssh.HostKeyCallback {
	pin = strings.ToLower(strings.NewReplacer(":", "", " ", "").Replace(strings.TrimSpace(pin)))
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		sum := sha256.Sum256(key.Marshal())
		fp := hex.EncodeToString(sum[:])
		if pin != "" && fp == pin {
			return nil
		}
		return &plugin.HostKeyError{Info: plugin.CertInfo{Kind: "ssh", Endpoint: addr, Fingerprint: fp,
			Display: ssh.FingerprintSHA256(key), Subject: key.Type()}}
	}
}

type sshHost struct {
	addr   string
	client *ssh.Client
}

func dialSSH(ctx context.Context, cfg map[string]string) (*sshHost, error) {
	addr := hostPort(cfg, "22")
	signer, err := ssh.ParsePrivateKey([]byte(strings.TrimSpace(cfg["private_key"]) + "\n"))
	if err != nil {
		return nil, errors.New("the SSH private key cannot be read: use Generate key")
	}
	user := strings.TrimSpace(cfg["user"])
	if user == "" {
		user = sshAccount
	}
	start := time.Now()
	fail := func(err error) (*sshHost, error) {
		plugin.RecordExec(ctx, addr, "(connect)", -1, time.Since(start), err)
		return nil, err
	}
	conn, err := (&net.Dialer{Timeout: 15 * time.Second}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return fail(err)
	}
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	// The callback's error is kept here: the ssh package does not promise to wrap it.
	var refused error
	check := hostKeyCallback(addr, cfg["pin_sha256"])
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, &ssh.ClientConfig{
		User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: func(h string, a net.Addr, k ssh.PublicKey) error { refused = check(h, a, k); return refused },
	})
	if err != nil {
		conn.Close()
		if refused != nil {
			return fail(refused)
		}
		if strings.Contains(err.Error(), "unable to authenticate") {
			return fail(fmt.Errorf("%s does not accept this key for the account %s: run the setup command on the server", addr, user))
		}
		return fail(err)
	}
	_ = conn.SetDeadline(time.Time{})
	return &sshHost{addr: addr, client: ssh.NewClient(c, chans, reqs)}, nil
}

func (s *sshHost) close() { _ = s.client.Close() }

// cappedBuffer keeps the first part of what a server sends and drops the rest.
type cappedBuffer struct{ bytes.Buffer }

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if room := 64<<10 - b.Len(); room > 0 {
		b.Buffer.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

// run runs one of the helper's commands. command is never built from free text: it is "list", or a verb
// and an id that matched serviceID.
func (s *sshHost) run(ctx context.Context, command string, stdin []byte) (string, error) {
	start := time.Now()
	out, exit, err := s.exec(ctx, command, stdin)
	plugin.RecordExec(ctx, s.addr, command, exit, time.Since(start), err)
	return out, err
}

func (s *sshHost) exec(ctx context.Context, command string, stdin []byte) (string, int, error) {
	sess, err := s.client.NewSession()
	if err != nil {
		return "", -1, err
	}
	defer sess.Close()
	var stdout, stderr cappedBuffer
	sess.Stdout, sess.Stderr, sess.Stdin = &stdout, &stderr, bytes.NewReader(stdin)
	done := make(chan error, 1)
	go func() { done <- sess.Run(command) }()
	select {
	case err = <-done:
	case <-ctx.Done():
		s.close()
		<-done
		return "", -1, fmt.Errorf("%s: no answer from the server: %w", command, ctx.Err())
	}
	var ee *ssh.ExitError
	if errors.As(err, &ee) {
		msg := strings.Join(strings.Fields(strings.TrimPrefix(stderr.String(), "certsmith-install: ")), " ")
		if msg == "" {
			msg = fmt.Sprintf("failed with status %d", ee.ExitStatus())
		}
		if len(msg) > 600 {
			msg = msg[:600] + "…"
		}
		return stdout.String(), ee.ExitStatus(), errors.New(msg)
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return stdout.String(), -1, err
	}
	return stdout.String(), 0, nil
}

// ---- services ----------------------------------------------------------------------------------

var serviceID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

type linuxService struct {
	ID, Type, Unit, Port, Name, Expires string
	Broken                              bool
}

func parseList(out string) (map[string]linuxService, []linuxService, error) {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if !strings.HasPrefix(lines[0], "certsmith-install ") {
		return nil, nil, errors.New("the server did not answer as the CertSmith helper: run the setup command on it")
	}
	byID := map[string]linuxService{}
	var all []linuxService
	for _, l := range lines[1:] {
		f := strings.Split(l, "\t")
		if !serviceID.MatchString(f[0]) {
			continue
		}
		s := linuxService{ID: f[0], Broken: len(f) != 6}
		if !s.Broken {
			s.Type, s.Unit, s.Port, s.Name, s.Expires = f[1], f[2], f[3], f[4], f[5]
		}
		byID[s.ID] = s
		all = append(all, s)
	}
	return byID, all, nil
}

func chosenServices(cfg map[string]string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, id := range plugin.Lines(cfg["services"]) {
		if !serviceID.MatchString(id) {
			return nil, fmt.Errorf("%q is not a service id: small letters, digits and dashes", id)
		}
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no services chosen")
	}
	return out, nil
}

// missing reports the first chosen service the server does not offer.
func missing(ids []string, byID map[string]linuxService) error {
	for _, id := range ids {
		s, ok := byID[id]
		if !ok {
			return fmt.Errorf("service %q is not approved on the server: run certsmith-install approve %s there", id, id)
		}
		if s.Broken {
			return fmt.Errorf("service %q is approved, but its files are missing or not safe to replace: run certsmith-install approve %s on the server again to see why", id, id)
		}
	}
	return nil
}

func (linuxTarget) Test(ctx context.Context, cfg map[string]string) (string, error) {
	h, err := dialSSH(ctx, cfg)
	if err != nil {
		return "", err
	}
	defer h.close()
	out, err := h.run(ctx, "list", nil)
	if err != nil {
		return "", err
	}
	byID, all, err := parseList(out)
	if err != nil {
		return "", err
	}
	var offered []string
	for _, s := range all {
		d := s.ID + " (" + s.Type + ", port " + s.Port
		if s.Expires != "" {
			d += ", now expires " + s.Expires
		}
		if s.Broken {
			d = s.ID + " (not usable"
		}
		offered = append(offered, d+")")
	}
	if len(offered) == 0 {
		return "", errors.New("connected, but no service is approved on the server yet: run certsmith-install approve there")
	}
	ids, err := chosenServices(cfg)
	if err == nil {
		err = missing(ids, byID)
	}
	if err != nil {
		return "", fmt.Errorf("%w. The server offers: %s", err, strings.Join(offered, "; "))
	}
	return "connected. The server offers: " + strings.Join(offered, "; "), nil
}

func (linuxTarget) Deploy(ctx context.Context, cfg map[string]string, b *plugin.Bundle) (string, error) {
	ids, err := chosenServices(cfg)
	if err != nil {
		return "", err
	}
	h, err := dialSSH(ctx, cfg)
	if err != nil {
		return "", err
	}
	defer h.close()
	out, err := h.run(ctx, "list", nil)
	if err != nil {
		return "", err
	}
	byID, _, err := parseList(out)
	if err == nil {
		err = missing(ids, byID)
	}
	if err != nil {
		return "", err
	}
	payload := append(bytes.TrimSpace(b.KeyPEM), '\n')
	payload = append(payload, b.FullChain...)

	host, _, _ := net.SplitHostPort(h.addr)
	var installed, notes []string
	// undo puts back every service already changed, the latest first
	undo := func(cause error) (string, error) {
		// the deployment's own time may be what ran out: going back gets its own
		uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
		defer cancel()
		u := h
		if ctx.Err() != nil { // the connection was dropped with the context
			if nh, derr := dialSSH(uctx, cfg); derr == nil {
				defer nh.close()
				u = nh
			}
		}
		for i := len(installed) - 1; i >= 0; i-- {
			if _, rerr := u.run(uctx, "rollback "+installed[i], nil); rerr != nil {
				cause = fmt.Errorf("%w; and %s could NOT be put back: %v", cause, installed[i], rerr)
			} else {
				cause = fmt.Errorf("%w; %s was put back as it was", cause, installed[i])
			}
		}
		return "", cause
	}
	for _, id := range ids {
		s := byID[id]
		addr, name := net.JoinHostPort(host, s.Port), serveName(s, b, host)
		before, _ := servedLeaf(ctx, addr, name)
		if _, err := h.run(ctx, "install "+id, payload); err != nil {
			if ctx.Err() != nil { // it was cut off: it may have finished after all
				installed = append(installed, id)
			}
			return undo(fmt.Errorf("%s: %w", id, err))
		}
		installed = append(installed, id)
		if before == nil {
			// it could not be reached before either (a firewall, or another address): the helper's own
			// checks are all there is, and the regular endpoint check will show the rest
			notes = append(notes, id+" (not checked: port "+s.Port+" cannot be reached from here)")
			continue
		}
		if err := waitServed(ctx, addr, name, b.Leaf.Raw); err != nil {
			return undo(fmt.Errorf("%s: %w", id, err))
		}
		notes = append(notes, id)
	}
	return "installed on " + h.addr + ": " + strings.Join(notes, ", "), nil
}

// serveName is the host name to ask a service for: the one it was approved with, else the
// certificate's first plain name.
func serveName(s linuxService, b *plugin.Bundle, host string) string {
	if s.Name != "" {
		return s.Name
	}
	for _, d := range b.Domains {
		if !strings.HasPrefix(d, "*") {
			return d
		}
	}
	return host
}

// servedLeaf is the certificate a service presents, whatever it is: nothing is verified or sent.
func servedLeaf(ctx context.Context, addr, name string) ([]byte, error) {
	if net.ParseIP(name) != nil {
		name = ""
	}
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 8 * time.Second},
		Config: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12, ServerName: name}}
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := d.DialContext(dctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	certs := conn.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, errors.New("no certificate presented")
	}
	return certs[0].Raw, nil
}

func waitServed(ctx context.Context, addr, name string, want []byte) error {
	deadline := time.Now().Add(linuxServeWait)
	for {
		got, err := servedLeaf(ctx, addr, name)
		if err == nil && bytes.Equal(got, want) {
			return nil
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			if err != nil {
				return fmt.Errorf("%s stopped answering after the change: %v", addr, err)
			}
			return fmt.Errorf("%s still serves another certificate after the change", addr)
		}
		select {
		case <-time.After(linuxServeRetry):
		case <-ctx.Done():
		}
	}
}
