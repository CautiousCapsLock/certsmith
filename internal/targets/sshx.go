package targets

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/CautiousCapsLock/certsmith/internal/plugin"
)

// SSH to a server on which nothing of CertSmith's is installed: an ordinary account, and sudo for the
// commands that need it. Every command is a fixed program with checked arguments; what is secret (the
// private key, a password) only ever travels on standard input, never in a command line.

// GenerateSSHKey makes a key pair: the private key in OpenSSH form, and the line for authorized_keys.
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
	return string(pem.EncodeToMemory(block)), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp))) + " " + comment, nil
}

// hostKeyCallback accepts exactly the pinned key. Anything else, a first connection included, is refused
// with the key that was offered, for the user to decide about.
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
	addr, user string
	client     *ssh.Client
	sudo       string // "password", "none" (sudo that asks for none) or "root" (the account is root)
	password   string // for sudo
}

func sshAuth(cfg map[string]string) ([]ssh.AuthMethod, error) {
	if cfg["auth"] == "password" {
		pw := cfg["password"]
		if pw == "" {
			return nil, errors.New("the account's password is required")
		}
		ask := ssh.KeyboardInteractive(func(_, _ string, qs []string, echo []bool) ([]string, error) {
			switch {
			case len(qs) == 0:
				return nil, nil
			case len(qs) == 1 && !echo[0] && strings.Contains(strings.ToLower(qs[0]), "password"):
				return []string{pw}, nil
			}
			return nil, errors.New("the server asks for more than a password (a one-time code?), which cannot be answered unattended: use a key")
		})
		return []ssh.AuthMethod{ssh.Password(pw), ask}, nil
	}
	key := strings.TrimSpace(strings.ReplaceAll(cfg["private_key"], "\r", ""))
	if key == "" {
		return nil, errors.New("an SSH private key is required: press Generate key, or paste one")
	}
	signer, err := ssh.ParsePrivateKey([]byte(key + "\n"))
	if err != nil {
		return nil, errors.New("the SSH private key cannot be read (a key with a passphrase cannot be used)")
	}
	return []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil
}

func dialSSH(ctx context.Context, cfg map[string]string) (*sshHost, error) {
	addr, user := hostPort(cfg, "22"), strings.TrimSpace(cfg["user"])
	if user == "" {
		return nil, errors.New("an account is required")
	}
	auth, err := sshAuth(cfg)
	if err != nil {
		return nil, err
	}
	h := &sshHost{addr: addr, user: user, sudo: cfg["sudo"], password: cfg["sudo_password"]}
	if h.password == "" && cfg["auth"] == "password" {
		h.password = cfg["password"]
	}
	if h.sudo == "password" && h.password == "" {
		return nil, errors.New("the sudo password is required (or choose that sudo asks for none)")
	}
	if strings.ContainsAny(h.password, "\r\n") {
		return nil, errors.New("a password cannot contain a line break")
	}
	start := time.Now()
	fail := func(err error) (*sshHost, error) {
		plugin.RecordExec(ctx, addr, "connect", "", -1, time.Since(start), err)
		return nil, err
	}
	conn, err := (&net.Dialer{Timeout: 15 * time.Second}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return fail(err)
	}
	_ = conn.SetDeadline(time.Now().Add(25 * time.Second))
	var refused error // kept here: the ssh package does not promise to wrap it
	check := hostKeyCallback(addr, cfg["pin_sha256"])
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, &ssh.ClientConfig{User: user, Auth: auth,
		HostKeyCallback: func(n string, a net.Addr, k ssh.PublicKey) error { refused = check(n, a, k); return refused }})
	if err != nil {
		conn.Close()
		switch {
		case refused != nil:
			return fail(refused)
		case strings.Contains(err.Error(), "unable to authenticate"):
			what := "key"
			if cfg["auth"] == "password" {
				what = "password"
			}
			return fail(fmt.Errorf("%s does not accept this %s for the account %s", addr, what, user))
		}
		return fail(err)
	}
	_ = conn.SetDeadline(time.Time{})
	plugin.RecordExec(ctx, addr, "connect", "as "+user, 0, time.Since(start), nil)
	h.client = ssh.NewClient(c, chans, reqs)
	return h, nil
}

func (s *sshHost) close() { _ = s.client.Close() }

// ---- commands ----------------------------------------------------------------------------------

const maxOutput = 2 << 20

var (
	errTruncated = errors.New("the server sent more than expected")
	plainArg     = regexp.MustCompile(`^[A-Za-z0-9@%._/+=-]+$`)
	sudoPrompt   = regexp.MustCompile(`(?i)(\[certsmith\] password:|password[^\n:]{0,60}:)\s*$`)
)

func shellQuote(a string) string {
	if plainArg.MatchString(a) {
		return a
	}
	return "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
}

func cmdline(argv []string) string {
	q := make([]string, len(argv))
	for i, a := range argv {
		q[i] = shellQuote(a)
	}
	return strings.Join(q, " ")
}

// plain runs a command as the account itself.
func (s *sshHost) plain(ctx context.Context, stdin []byte, argv ...string) ([]byte, error) {
	return s.run(ctx, argv[0], argv, cmdline(argv), false, stdin)
}

// asOwner turns a run as "#uid:gid", an owner the host has no account for (a container's user, in a folder
// mounted from the host), into a run as root through setpriv: sudo refuses to run as an id with no account
// unless it is set up to, and runuser takes names only.
func asOwner(runAs string, argv []string) (string, []string) {
	id, ok := strings.CutPrefix(runAs, "#")
	if !ok {
		return runAs, argv
	}
	uid, gid, _ := strings.Cut(id, ":")
	if gid == "" {
		gid = uid
	}
	return "", append([]string{"setpriv", "--reuid=" + uid, "--regid=" + gid, "--clear-groups", "--"}, argv...)
}

// asRule is a sudo rule's "(account) command" for a command run as runAs.
func asRule(runAs, cmd string) string {
	if strings.HasPrefix(runAs, "#") {
		_, argv := asOwner(runAs, nil)
		return "(root) " + strings.Join(argv, " ") + " " + cmd
	}
	if runAs == "" {
		runAs = "root"
	}
	return "(" + runAs + ") " + cmd
}

// priv runs a command as runAs ("" for root) through sudo.
func (s *sshHost) priv(ctx context.Context, runAs string, stdin []byte, argv ...string) ([]byte, error) {
	runAs, argv = asOwner(runAs, argv)
	var pre []string
	switch s.sudo {
	case "root":
		if runAs != "" {
			pre = []string{"runuser", "-u", runAs, "--"}
		}
	case "none":
		pre = []string{"env", "LC_ALL=C", "sudo", "-n"}
	default:
		// -k: ask every time, so that whether a password is wanted is never a matter of timing
		pre = []string{"env", "LC_ALL=C", "sudo", "-k", "-S", "-p", "[certsmith] Password: "}
	}
	if s.sudo != "root" {
		if runAs != "" {
			pre = append(pre, "-u", runAs)
		}
		pre = append(pre, "--")
	}
	return s.run(ctx, argv[0], append(pre, argv...), cmdline(append(pre, argv...)), s.sudo == "password", stdin)
}

func (s *sshHost) run(ctx context.Context, name string, argv []string, line string, askPass bool, stdin []byte) ([]byte, error) {
	start := time.Now()
	out, exit, err := s.exec(ctx, line, askPass, stdin)
	detail := strings.Join(argv, " ")
	if len(detail) > 300 {
		detail = detail[:300] + "…"
	}
	plugin.RecordExec(ctx, s.addr, name, detail, exit, time.Since(start), err)
	return out, err
}

// watchedBuffer keeps what a command says on standard error and notices sudo's prompts in it.
type watchedBuffer struct {
	mu      sync.Mutex
	buf     bytes.Buffer
	from    int // where the text after the last prompt starts
	prompts chan struct{}
}

func (w *watchedBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if room := 64<<10 - w.buf.Len(); room > 0 {
		w.buf.Write(p[:min(room, len(p))])
	}
	if w.prompts != nil && sudoPrompt.Match(w.buf.Bytes()[w.from:]) {
		w.from = w.buf.Len()
		select {
		case w.prompts <- struct{}{}:
		default:
		}
	}
	return len(p), nil
}

func (w *watchedBuffer) text() string { w.mu.Lock(); defer w.mu.Unlock(); return w.buf.String() }

// limitedBuffer keeps a command's output up to maxOutput. The buffer is a named field, not embedded:
// embedded, its ReadFrom would be promoted, and io.Copy (which the ssh package uses) would call it and
// read without limit past this Write.
type limitedBuffer struct {
	buf  bytes.Buffer
	over bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) > maxOutput {
		b.over = true
		return len(p), nil
	}
	return b.buf.Write(p)
}

func (b *limitedBuffer) Len() int       { return b.buf.Len() }
func (b *limitedBuffer) Bytes() []byte  { return b.buf.Bytes() }
func (b *limitedBuffer) String() string { return b.buf.String() }

func (s *sshHost) exec(ctx context.Context, line string, askPass bool, stdin []byte) ([]byte, int, error) {
	// Opening a session and starting the command wait on the server and take no context: a server
	// that stops answering would hold the engine for good. Closing the connection ends the wait.
	stopClose := context.AfterFunc(ctx, func() { _ = s.client.Close() })
	defer stopClose()
	sess, err := s.client.NewSession()
	if err != nil {
		return nil, -1, err
	}
	defer sess.Close()
	in, err := sess.StdinPipe()
	if err != nil {
		return nil, -1, err
	}
	var stdout limitedBuffer
	stderr := &watchedBuffer{}
	if askPass {
		stderr.prompts = make(chan struct{}, 4)
	}
	sess.Stdout, sess.Stderr = &stdout, stderr
	if err := sess.Start(line); err != nil {
		return nil, -1, err
	}
	done := make(chan error, 1)
	go func() { done <- sess.Wait() }()
	feed := func(data []byte) { go func() { _, _ = in.Write(data); _ = in.Close() }() }
	stop := func(err error) ([]byte, int, error) { _ = sess.Close(); return nil, -1, err }

	answered := false
	if !askPass {
		feed(stdin)
	}
	noPrompt := time.NewTimer(20 * time.Second)
	defer noPrompt.Stop()
	for {
		select {
		case err = <-done:
			return s.result(&stdout, stderr, err)
		case <-stderr.prompts:
			if answered { // never offer it twice: repeated failures lock accounts
				return stop(errors.New("sudo did not accept the password"))
			}
			answered = true
			// The password goes first, alone on its line; sudo reads no further than that. Commands that
			// are sent a private key only run after others have shown that the password is right.
			feed(append([]byte(s.password+"\n"), stdin...))
		case <-noPrompt.C:
			if askPass && !answered {
				return stop(errors.New("sudo did not ask for a password: choose that it asks for none"))
			}
		case <-ctx.Done():
			_ = s.client.Close()
			return nil, -1, fmt.Errorf("no answer from the server: %w", ctx.Err())
		}
	}
}

func (s *sshHost) result(stdout *limitedBuffer, stderr *watchedBuffer, err error) ([]byte, int, error) {
	if stdout.over {
		return nil, -1, errTruncated
	}
	var ee *ssh.ExitError
	if errors.As(err, &ee) {
		msg := strings.Join(strings.Fields(strings.ReplaceAll(stderr.text(), "[certsmith] Password:", "")), " ")
		low := strings.ToLower(msg)
		switch {
		case strings.Contains(low, "a password is required") || strings.Contains(low, "authentication is required"): // sudo, sudo-rs
			msg = "sudo asks for a password on this server: choose that and enter it"
		case strings.Contains(low, "incorrect password attempt") || strings.Contains(low, "incorrect authentication attempt"):
			msg = "sudo did not accept the password"
		case strings.Contains(low, "not in the sudoers") || strings.Contains(low, "not allowed to") || strings.Contains(low, "afraid i can't do that"):
			msg = "sudo does not let " + s.user + " run this (" + msg + ")"
		case strings.Contains(low, "terminal is required") || strings.Contains(low, "must have a tty"):
			msg = "sudo on this server insists on a terminal (requiretty), which cannot be given"
		case msg == "":
			msg = fmt.Sprintf("failed with status %d", ee.ExitStatus())
		}
		if len(msg) > 600 {
			msg = msg[:600] + "…"
		}
		return stdout.Bytes(), ee.ExitStatus(), errors.New(msg)
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, -1, err
	}
	return stdout.Bytes(), 0, nil
}
