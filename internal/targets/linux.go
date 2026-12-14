package targets

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"

	"github.com/CautiousCapsLock/certsmith/internal/plugin"
)

func init() { plugin.RegisterTarget(linuxTarget{}) }

// linuxTarget replaces the certificate of services on a Linux server (Apache, Tomcat) over SSH, with an
// ordinary account that may use sudo. Nothing is installed or left on the server: the files a service
// already uses are read (to be able to go back), overwritten in place, and the service reloaded.
type linuxTarget struct{}

// How long a service may take to serve the new certificate after it was reloaded or restarted.
var (
	linuxServeWait  = 75 * time.Second
	linuxServeRetry = 3 * time.Second
)

// LoginFields are the settings for signing in to a server, which a saved login can hold instead.
func LoginFields() []plugin.Field {
	return []plugin.Field{
		plugin.Field{Key: "user", Label: "Account", Type: "text", Help: "An ordinary account that may use sudo. Nothing is installed on the server."},
		plugin.Field{Key: "auth", Label: "Sign in with", Type: "select", Options: []string{"key", "password"}, Default: "key"},
		plugin.Field{Key: "private_key", Label: "SSH private key", Type: "textarea", Secret: true, ShowIf: "auth=key",
			Help: "Generate one here, or paste an existing key without a passphrase. It is stored encrypted."},
		plugin.Field{Key: "password", Label: "Account password", Type: "password", Secret: true, ShowIf: "auth=password", Help: "Stored encrypted."},
		plugin.Field{Key: "sudo", Label: "Sudo", Type: "select", Options: []string{"password", "none", "root"}, Default: "password",
			Help: "password: sudo asks for one. none: sudo asks for nothing (NOPASSWD). root: the account is root, so sudo is not used."},
		plugin.Field{Key: "sudo_password", Label: "Sudo password", Type: "password", Secret: true, ShowIf: "sudo=password",
			Help: "Asked for once and stored encrypted. Leave empty when it is the account password entered above."},
	}
}

func loginKeys() []string {
	var out []string
	for _, f := range LoginFields() {
		out = append(out, f.Key)
	}
	return out
}

func (linuxTarget) Descriptor() plugin.Descriptor {
	fields := connFields("22", "e.g. web1.lab.example")
	fields = append(fields, plugin.Field{Key: "login", Type: "hidden"})
	fields = append(fields, LoginFields()...)
	fields = append(fields,
		plugin.Field{Key: "keystore_format", Label: "Tomcat keystore encryption", Type: "select", Options: []string{"modern", "legacy"}, Default: "modern", Advanced: true,
			Help: "legacy (3DES) is for Java older than 8u301 or 11.0.12."},
		plugin.Field{Key: "bindings", Type: "hidden"},
		plugin.Field{Key: "verify", Label: "Verify addresses", Type: "textarea", NoRedeploy: true,
			Help: "Optional extra host:port endpoints to check, one per line. The ticked services are checked automatically."},
		plugin.Field{Key: "pin_sha256", Type: "hidden", NoRedeploy: true},
	)
	deploy := func(path, purpose, when string, changes bool) plugin.CallDoc {
		return plugin.CallDoc{Op: "deploy", Method: "SSH", Path: path, Purpose: purpose, When: when, Changes: changes}
	}
	return plugin.Descriptor{
		Kind:        "linux",
		Vendor:      "Linux server",
		Label:       "Apache, Tomcat, Gunicorn, Hypercorn (over SSH)",
		Discover:    true,
		SharedLogin: loginKeys(),
		Help: "Signs in with an ordinary account, finds the certificates Apache, Tomcat, Gunicorn and Hypercorn use, and replaces the ones you tick. " +
			"Nothing is installed or left on the server.",
		Fields: fields,
		Calls: []plugin.CallDoc{
			{Op: "test", Method: "SSH", Path: "connect", Purpose: "Signs in, checking that the server's host key is the trusted one."},
			{Op: "test", Method: "SSH", Path: "true", Purpose: "Proves that sudo works."},
			{Op: "test", Method: "SSH", Path: "sh", Purpose: "Looks for running Apache and Tomcat services (a fixed script that only reads)."},
			{Op: "test", Method: "SSH", Path: "grep", Purpose: "Reads the certificate settings in Apache's configuration.", When: "Apache is found"},
			{Op: "test", Method: "SSH", Path: "cat", Purpose: "Reads Tomcat's server.xml, and the certificates in use (never the keys) to show when they expire."},
			{Op: "test", Method: "SSH", Path: "readlink", Purpose: "Finds the real file behind each certificate path."},
			{Op: "test", Method: "SSH", Path: "stat", Purpose: "Reads who owns each file and the directories it is in."},
			deploy("connect", "Signs in, checking that the server's host key is the trusted one.", "", false),
			deploy("stat", "Checks that each file is safe to overwrite.", "", false),
			deploy("cat", "Reads the files about to be replaced, to be able to put them back, and reads each one again after writing it. A keystore's password is read from server.xml.", "", false),
			deploy("openssl", "Builds the keystore on the server, in memory.", "Tomcat's configuration names a key alias", false),
			deploy("tee", "Writes the new certificate, key or keystore into the file, as the file's owner. On failure, writes the previous contents back.", "", true),
			deploy("apache2ctl", "Tests Apache's configuration (apachectl or httpd on some systems).", "Apache", false),
			deploy("apachectl", "Tests Apache's configuration.", "Apache, where it has this name", false),
			deploy("httpd", "Tests Apache's configuration.", "Apache, where it has this name", false),
			deploy("systemctl", "Reloads Apache or restarts Tomcat, then checks that it is running.", "", true),
		},
	}
}

// ---- what can be replaced ------------------------------------------------------------------------

// binding is one place on the server that uses a certificate, as found by Discover and ticked by the
// user. It is stored with the target, and everything in it is checked again before it is used.
type binding struct {
	ID    string `json:"id"`
	Type  string `json:"type"` // apache | tomcat | gunicorn | hypercorn | files
	Unit  string `json:"unit"`
	Where string `json:"where"`
	Name  string `json:"name,omitempty"`
	Port  string `json:"port"`
	Ctl   string `json:"ctl,omitempty"` // apache: the program that tests its configuration
	// Container is the Docker container the server runs in, instead of a systemd unit. Its files are the
	// host side of the folders mounted into it.
	Container string `json:"container,omitempty"`

	Cert  string `json:"cert,omitempty"`
	Key   string `json:"key,omitempty"` // empty: the key is in the certificate file
	Chain string `json:"chain,omitempty"`

	Keystore  string `json:"keystore,omitempty"`
	Alias     string `json:"alias,omitempty"`
	ServerXML string `json:"server_xml,omitempty"` // where the keystore's password is read from
	Connector int    `json:"connector,omitempty"`  // which keystore setting in it, counted from 1

	// Manual is a "files" service entered by hand: certificate files that any server reads, and what to
	// restart (a systemd unit, a container, or nothing). Discovery shows it again with what is there now.
	Manual bool `json:"manual,omitempty"`
}

var (
	pathRe      = regexp.MustCompile(`^/[A-Za-z0-9@._/+-]+$`)
	containerRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	unitRe      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@._-]*$`)
	userRe      = regexp.MustCompile(`^[a-z_][a-z0-9_-]*\$?$`)
	aliasRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]*$`)
	nameRe      = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*$`)
)

func goodPath(p string) bool {
	return pathRe.MatchString(p) && !strings.Contains(p+"/", "/../") && !strings.Contains(p+"/", "/./") && !strings.Contains(p, "//")
}

func (b binding) check() error {
	bad := func(what string) error { return fmt.Errorf("%s: %s cannot be used", b.Where, what) }
	if b.Type != "apache" && b.Type != "tomcat" && b.Type != "gunicorn" && b.Type != "hypercorn" && b.Type != "files" {
		return bad("the type")
	}
	switch {
	case b.Container != "":
		if b.Unit != "" || !containerRe.MatchString(b.Container) || (b.Type != "gunicorn" && b.Type != "hypercorn" && b.Type != "files") {
			return bad("the container")
		}
	case b.Type == "files" && b.Unit == "": // nothing is restarted: the server reads its files again by itself
	case !unitRe.MatchString(b.Unit):
		return bad("the service name")
	}
	if n, err := strconv.Atoi(b.Port); (err != nil || n < 1 || n > 65535) && !(b.Type == "files" && b.Port == "") {
		return bad("the port")
	}
	if b.Manual && b.Type != "files" {
		return bad("the type")
	}
	if b.Name != "" && !nameRe.MatchString(b.Name) {
		return bad("the host name")
	}
	if b.Type == "apache" && b.Ctl != "apache2ctl" && b.Ctl != "apachectl" && b.Ctl != "httpd" {
		return bad("the configuration test")
	}
	if b.Keystore != "" {
		if b.Type != "tomcat" || !goodPath(b.ServerXML) || b.Connector < 1 || b.Cert+b.Key+b.Chain != "" {
			return bad("the keystore")
		}
		if b.Alias != "" && !aliasRe.MatchString(b.Alias) {
			return bad("the key alias")
		}
	} else if b.Cert == "" {
		return bad("the certificate file")
	}
	seen := map[string]bool{}
	for _, p := range b.files() {
		if !goodPath(p) || seen[p] {
			return bad("the path " + p)
		}
		seen[p] = true
	}
	return nil
}

// service is what is reloaded or restarted: a systemd unit, or a container.
func (b binding) service() string {
	if b.Container != "" {
		return "container " + b.Container
	}
	if b.Unit == "" {
		return "files with nothing to restart"
	}
	return b.Unit
}

func (b binding) files() []string {
	var out []string
	for _, p := range []string{b.Key, b.Cert, b.Chain, b.Keystore} {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func chosenBindings(cfg map[string]string) ([]binding, error) {
	var out []binding
	if s := strings.TrimSpace(cfg["bindings"]); s != "" {
		if err := json.Unmarshal([]byte(s), &out); err != nil {
			return nil, errors.New("the chosen services cannot be read: choose them again")
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no service is ticked: press Find certificates and tick the ones to replace")
	}
	for _, b := range out {
		if err := b.check(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// DefaultProbes are the endpoints of the ticked services.
func (linuxTarget) DefaultProbes(cfg map[string]string) []string {
	bs, err := chosenBindings(cfg)
	if err != nil {
		return nil
	}
	host, _, _ := net.SplitHostPort(hostPort(cfg, "22"))
	var out []string
	for _, b := range bs {
		// by name where there is one: the server may answer with another site's certificate otherwise
		if b.Port == "" {
			continue // no port given: there is nothing to watch
		}
		h := host
		if b.Name != "" {
			h = b.Name
		}
		out = append(out, net.JoinHostPort(h, b.Port))
	}
	return out
}

// ---- files ---------------------------------------------------------------------------------------

type fileStat struct {
	mode  uint64
	uid   string
	owner string
}

func (f fileStat) isReg() bool { return f.mode&0o170000 == 0o100000 }
func (f fileStat) isDir() bool { return f.mode&0o170000 == 0o040000 }

// statArgs asks for type and mode (hex), owner id and owner name, one line per path.
func statArgs(paths []string) []string {
	return append([]string{"stat", "-c", "%f/%u/%U", "--"}, paths...)
}

func ancestors(p string) []string {
	out := []string{p}
	for i := strings.LastIndexByte(p, '/'); i > 0; i = strings.LastIndexByte(p[:i], '/') {
		out = append(out, p[:i])
	}
	return append(out, "/")
}

func parseStats(out []byte, n int) ([]fileStat, error) {
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) != n {
		return nil, errors.New("stat answered unexpectedly")
	}
	res := make([]fileStat, n)
	for i, l := range lines {
		f := strings.SplitN(l, "/", 3)
		if len(f) != 3 {
			return nil, errors.New("stat answered unexpectedly")
		}
		m, err := strconv.ParseUint(f[0], 16, 32)
		if err != nil {
			return nil, errors.New("stat answered unexpectedly")
		}
		res[i] = fileStat{m, f[1], f[2]}
	}
	return res, nil
}

// writer decides as whom a file is written. A file of root is written as root, but only where every
// directory leading to it can be changed by root alone: otherwise another account could put a link in its
// place and have root write somewhere else. Any other file is written as its owner, who can reach nothing
// that way that they could not already.
func writer(p string, st []fileStat) (string, error) {
	if !st[0].isReg() {
		return "", fmt.Errorf("%s is not an ordinary file", p)
	}
	for i, d := range st[1:] {
		if !d.isDir() {
			return "", fmt.Errorf("%s leads through a link", p)
		}
		if st[0].uid == "0" && (d.uid != "0" || d.mode&0o022 != 0) {
			return "", fmt.Errorf("%s belongs to root but is in %s, which others can change: give the file to the service's account (chown), or move it", p, ancestors(p)[i+1])
		}
	}
	if st[0].uid == "0" {
		return "", nil
	}
	if userRe.MatchString(st[0].owner) {
		return st[0].owner, nil
	}
	// a file of an account the host does not name, as in a container's mounted folder: sudo takes its number
	if _, err := strconv.Atoi(st[0].uid); err == nil && st[0].owner == "UNKNOWN" {
		return "#" + st[0].uid, nil
	}
	return "", fmt.Errorf("the owner of %s cannot be used", p)
}

// writerOf says as whom a file is written, and whether it has to be created first: a file that is not there yet,
// in a folder that is (a service that reads its certificate only once one is put there). A new file is written as
// the folder's owner, under the same rule as a file of that owner.
func (s *sshHost) writerOf(ctx context.Context, p string) (as string, create bool, err error) {
	up := ancestors(p)
	out, err := s.priv(ctx, "", nil, statArgs(up)...)
	if err != nil {
		if !strings.Contains(err.Error(), "No such file or directory") {
			return "", false, fmt.Errorf("%s: %w", p, err)
		}
		dout, derr := s.priv(ctx, "", nil, statArgs(up[1:])...)
		if derr != nil {
			return "", false, fmt.Errorf("%s does not exist, nor does its folder %s", p, up[1])
		}
		dirs, perr := parseStats(dout, len(up)-1)
		if perr != nil {
			return "", false, fmt.Errorf("%s: %w", p, perr)
		}
		as, err := creator(p, dirs)
		if err == nil {
			as, err = s.withGroup(ctx, as, up[1])
		}
		return as, true, err
	}
	st, err := parseStats(out, len(up))
	if err != nil {
		return "", false, fmt.Errorf("%s: %w", p, err)
	}
	if as, err = writer(p, st); err == nil {
		as, err = s.withGroup(ctx, as, p)
	}
	return as, false, err
}

// withGroup adds the group of p to a numeric owner ("#uid" becomes "#uid:gid"), so that a file is written, and
// created, with the owner and group the container's user has.
func (s *sshHost) withGroup(ctx context.Context, as, p string) (string, error) {
	if !strings.HasPrefix(as, "#") {
		return as, nil
	}
	out, err := s.priv(ctx, "", nil, "stat", "-c", "%g", "--", p)
	g := strings.TrimSpace(string(out))
	if _, aerr := strconv.Atoi(g); err != nil || aerr != nil {
		return "", fmt.Errorf("the group of %s could not be read: %v", p, err)
	}
	return as + ":" + g, nil
}

// creator is writer for a file that does not exist yet: it is treated as a file of its folder's owner.
func creator(p string, dirs []fileStat) (string, error) {
	if !dirs[0].isDir() {
		return "", fmt.Errorf("%s cannot be created: %s is not a folder", p, ancestors(p)[1])
	}
	return writer(p, append([]fileStat{{mode: 0o100600, uid: dirs[0].uid, owner: dirs[0].owner}}, dirs...))
}

// newMode is the mode a created file gets: a private key, a keystore, or a certificate file that also holds
// the key (no separate key file), is for its owner alone.
func newMode(b binding, p string) string {
	if p == b.Key || p == b.Keystore || (p == b.Cert && b.Key == "") {
		return "600"
	}
	return "644"
}

// createFile makes an empty file with the mode it must have before anything secret is written to it.
func (s *sshHost) createFile(ctx context.Context, p, as, mode string) error {
	if _, err := s.priv(ctx, as, nil, "install", "-m", mode, "/dev/null", p); err != nil {
		return fmt.Errorf("create %s: %w", p, err)
	}
	return nil
}

// putFile overwrites a file in place, which keeps its owner, mode and security label, and reads it back.
func (s *sshHost) putFile(ctx context.Context, p, as string, data []byte) error {
	if _, err := s.priv(ctx, as, data, "tee", "--", p); err != nil {
		return fmt.Errorf("write %s: %w", p, err)
	}
	// read back as the account that wrote it: the path is in that account's hands, so root reading it
	// could be pointed at a file the account may not read
	got, err := s.priv(ctx, as, nil, "cat", "--", p)
	if err != nil {
		return fmt.Errorf("check %s: %w", p, err)
	}
	if !bytes.Equal(got, data) {
		return fmt.Errorf("%s does not hold what was written to it", p)
	}
	return nil
}

// ---- deploy --------------------------------------------------------------------------------------

type change struct {
	path, as string
	old, new []byte
	written  bool
	create   string // the mode of a file that is not there yet and is created; "" for one that is replaced
}

// service is everything to do for one unit: it is reloaded or restarted once, whatever it holds.
type service struct {
	bs      []binding
	changes []*change
	touched bool
}

func (linuxTarget) Deploy(ctx context.Context, cfg map[string]string, b *plugin.Bundle) (string, error) {
	bs, err := chosenBindings(cfg)
	if err != nil {
		return "", err
	}
	h, err := dialSSH(ctx, cfg)
	if err != nil {
		return "", err
	}
	defer h.close()

	// Everything is prepared, and everything that can be refused is refused, before anything is changed.
	var units []string
	byUnit := map[string]*service{}
	seen := map[string]*change{}
	for _, x := range bs {
		sv := byUnit[x.service()]
		if sv == nil {
			sv = &service{}
			byUnit[x.service()] = sv
			units = append(units, x.service())
		}
		sv.bs = append(sv.bs, x)
		want, err := h.contents(ctx, cfg, x, b)
		if err != nil {
			return "", fmt.Errorf("%s: %w", x.Where, err)
		}
		for _, p := range x.files() {
			if c := seen[p]; c != nil {
				if !bytes.Equal(c.new, want[p]) {
					return "", fmt.Errorf("%s is used in two different ways by the ticked services", p)
				}
				continue
			}
			as, create, err := h.writerOf(ctx, p)
			if err != nil {
				return "", err
			}
			c := &change{path: p, as: as, new: want[p]}
			if create {
				c.create = newMode(x, p)
			} else if c.old, err = h.priv(ctx, as, nil, "cat", "--", p); err != nil { // as its writer: see putFile
				return "", fmt.Errorf("read %s: %w", p, err)
			}
			seen[p] = c
			sv.changes = append(sv.changes, c)
		}
	}

	host, _, _ := net.SplitHostPort(h.addr)
	var notes []string
	for i, u := range units {
		sv := byUnit[u]
		n, err := h.deployService(ctx, host, sv, b)
		if err == nil {
			notes = append(notes, n...)
			continue
		}
		// put back this service and the ones before it, the latest first
		cause := fmt.Errorf("%s: %w", u, err)
		uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Minute)
		defer cancel()
		back := h
		if _, _, perr := h.client.SendRequest("keepalive@openssh.com", true, nil); perr != nil || ctx.Err() != nil {
			nh, derr := dialSSH(uctx, cfg)
			if derr != nil {
				return "", fmt.Errorf("%w; and the server cannot be reached to put the previous files back: %v", cause, derr)
			}
			defer nh.close()
			back = nh
		}
		for j := i; j >= 0; j-- {
			if msg := back.restore(uctx, byUnit[units[j]]); msg != "" {
				cause = fmt.Errorf("%w; %s %s", cause, units[j], msg)
			}
		}
		return "", cause
	}
	return "installed on " + h.addr + ": " + strings.Join(notes, ", "), nil
}

func (h *sshHost) deployService(ctx context.Context, host string, sv *service, b *plugin.Bundle) ([]string, error) {
	reachable := make([]bool, len(sv.bs))
	for i, x := range sv.bs {
		if x.Port == "" {
			continue
		}
		_, err := servedLeaf(ctx, net.JoinHostPort(host, x.Port), serveName(x, b, host))
		reachable[i] = err == nil
	}
	for _, c := range sv.changes {
		c.written = true // before the attempt: a write that was cut off may have happened
		if c.create != "" {
			if err := h.createFile(ctx, c.path, c.as, c.create); err != nil {
				return nil, err
			}
		}
		if err := h.putFile(ctx, c.path, c.as, c.new); err != nil {
			return nil, err
		}
	}
	if err := h.testConfig(ctx, sv.bs[0]); err != nil {
		return nil, err
	}
	sv.touched = true
	if err := h.apply(ctx, sv.bs[0]); err != nil {
		return nil, err
	}
	var notes []string
	for i, x := range sv.bs {
		if x.Port == "" {
			notes = append(notes, x.Where+" (not checked: no port was given)")
			continue
		}
		if !reachable[i] {
			notes = append(notes, x.Where+" (not checked: port "+x.Port+" could not be reached from here)")
			continue
		}
		if err := waitServed(ctx, net.JoinHostPort(host, x.Port), serveName(x, b, host), b.Leaf.Raw); err != nil {
			return nil, err
		}
		notes = append(notes, x.Where)
	}
	return notes, nil
}

// restore puts a service's files back. It answers what to tell the user, or "" when nothing was changed.
func (h *sshHost) restore(ctx context.Context, sv *service) string {
	changed := false
	for _, c := range sv.changes {
		if !c.written {
			continue
		}
		changed = true
		if c.create != "" {
			// it was not there before: take it away again, so the service is as it was
			if _, err := h.priv(ctx, c.as, nil, "rm", "-f", "--", c.path); err != nil {
				return "could NOT be put back: remove " + c.path + ": " + err.Error()
			}
			continue
		}
		if err := h.putFile(ctx, c.path, c.as, c.old); err != nil {
			return "could NOT be put back: " + err.Error()
		}
	}
	if !changed {
		return ""
	}
	if sv.touched {
		if err := h.apply(ctx, sv.bs[0]); err != nil {
			return "has its previous files back, but is NOT running properly: " + err.Error()
		}
	}
	return "was put back as it was"
}

func (h *sshHost) testConfig(ctx context.Context, x binding) error {
	if x.Type != "apache" {
		return nil // tomcat has no safe way to test its configuration
	}
	if _, err := h.priv(ctx, "", nil, x.Ctl, "-t"); err != nil {
		return fmt.Errorf("the configuration test failed, so nothing was reloaded: %w", err)
	}
	return nil
}

// apply makes the service use its files: Apache reads them again on a reload, Gunicorn when its workers are
// reloaded, Tomcat and Hypercorn only when they start.
func (h *sshHost) apply(ctx context.Context, x binding) error {
	if x.Container != "" {
		// a container is started again with what its mounted folders now hold
		if _, err := h.priv(ctx, "", nil, "docker", "restart", x.Container); err != nil {
			return fmt.Errorf("restart: %w", err)
		}
		select {
		case <-time.After(linuxServeRetry):
		case <-ctx.Done():
			return ctx.Err()
		}
		out, err := h.priv(ctx, "", nil, "docker", "inspect", "-f", "{{.State.Running}}", x.Container)
		if err != nil || strings.TrimSpace(string(out)) != "true" {
			return fmt.Errorf("the container %s is not running after the restart", x.Container)
		}
		return nil
	}
	if x.Unit == "" {
		return nil // files with nothing to restart (check allows this only for them)
	}
	verb := "reload"
	switch x.Type {
	case "tomcat", "hypercorn", "files":
		verb = "restart"
	case "gunicorn":
		verb = "reload-or-restart" // a graceful reload where its service file defines one (Gunicorn's own does)
	}
	if _, err := h.priv(ctx, "", nil, "systemctl", verb, x.Unit); err != nil {
		return fmt.Errorf("%s: %w", verb, err)
	}
	select {
	case <-time.After(linuxServeRetry):
	case <-ctx.Done():
		return ctx.Err()
	}
	if _, err := h.plain(ctx, nil, "systemctl", "is-active", x.Unit); err != nil {
		return fmt.Errorf("%s is not running after the %s", x.Unit, verb)
	}
	return nil
}

// contents is what each of a binding's files is to hold.
func (h *sshHost) contents(ctx context.Context, cfg map[string]string, x binding, b *plugin.Bundle) (map[string][]byte, error) {
	nl := func(p []byte) []byte { return append(bytes.TrimSpace(append([]byte(nil), p...)), '\n') }
	if x.Keystore != "" {
		ks, err := h.keystore(ctx, cfg, x, b)
		return map[string][]byte{x.Keystore: ks}, err
	}
	out := map[string][]byte{}
	cert := nl(b.FullChain)
	if x.Chain != "" && len(bytes.TrimSpace(b.ChainPEM)) > 0 {
		cert, out[x.Chain] = nl(b.CertPEM), nl(b.ChainPEM)
	} else if x.Chain != "" {
		return nil, errors.New("it has a chain file, but this certificate has no chain")
	}
	if x.Key == "" {
		cert = append(cert, nl(b.KeyPEM)...)
	} else {
		out[x.Key] = nl(b.KeyPEM)
	}
	out[x.Cert] = cert
	return out, nil
}

func (h *sshHost) keystore(ctx context.Context, cfg map[string]string, x binding, b *plugin.Bundle) ([]byte, error) {
	xmlb, err := h.priv(ctx, "", nil, "cat", "--", x.ServerXML)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", x.ServerXML, err)
	}
	conns, err := tomcatConnectors(xmlb)
	if err != nil {
		return nil, err
	}
	if x.Connector > len(conns) {
		return nil, fmt.Errorf("%s has changed since this was ticked: find the certificates again", x.ServerXML)
	}
	c := conns[x.Connector-1]
	if c.port != x.Port || c.alias != x.Alias || c.keystore == "" {
		return nil, fmt.Errorf("%s has changed since this was ticked: find the certificates again", x.ServerXML)
	}
	if why := c.unusable(); why != "" {
		return nil, errors.New(why)
	}
	if x.Alias != "" {
		return h.opensslKeystore(ctx, x.Alias, c.password, b)
	}
	pair, err := tls.X509KeyPair(b.FullChain, b.KeyPEM)
	if err != nil {
		return nil, err
	}
	enc := pkcs12.Modern
	if cfg["keystore_format"] == "legacy" {
		enc = pkcs12.LegacyDES
	}
	return enc.Encode(pair.PrivateKey, b.Leaf, chainCerts(b.ChainPEM), c.password)
}

// opensslKeystore has the server build a keystore whose key has a name, which the library used otherwise
// cannot give it. The key and password go in on standard input and the keystore comes back on standard
// output: no file is made and no privilege is used.
func (h *sshHost) opensslKeystore(ctx context.Context, alias, password string, b *plugin.Bundle) ([]byte, error) {
	script := "openssl pkcs12 -export -name " + shellQuote(alias) + " -inkey /dev/fd/4 -in /dev/fd/5 -passout fd:3 3<<'CS_PASS' 4<<'CS_KEY' 5<<'CS_CERT'\n" +
		password + "\nCS_PASS\n" + strings.TrimSpace(string(b.KeyPEM)) + "\nCS_KEY\n" + strings.TrimSpace(string(b.FullChain)) + "\nCS_CERT\n"
	out, err := h.run(ctx, "openssl", []string{"openssl", "pkcs12", "-export", "-name", alias}, "sh -s", false, []byte(script))
	if err != nil {
		return nil, fmt.Errorf("build the keystore: %w", err)
	}
	_, leaf, _, err := pkcs12.DecodeChain(out, password)
	if err != nil || !bytes.Equal(leaf.Raw, b.Leaf.Raw) {
		return nil, errors.New("the keystore the server built cannot be read back")
	}
	return out, nil
}

// ---- what is served ------------------------------------------------------------------------------

// serveName is the host name to ask a service for: its own, else the certificate's first plain name.
func serveName(x binding, b *plugin.Bundle, host string) string {
	if x.Name != "" {
		return x.Name
	}
	for _, d := range b.Domains {
		if !strings.HasPrefix(d, "*") {
			return d
		}
	}
	return host
}

// servedLeaf is the certificate a service presents, whatever it is: nothing is verified or sent.
func servedLeaf(ctx context.Context, addr, name string) (*x509.Certificate, error) {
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
	return certs[0], nil
}

func waitServed(ctx context.Context, addr, name string, want []byte) error {
	deadline := time.Now().Add(linuxServeWait)
	for {
		got, err := servedLeaf(ctx, addr, name)
		if err == nil && bytes.Equal(got.Raw, want) {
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
