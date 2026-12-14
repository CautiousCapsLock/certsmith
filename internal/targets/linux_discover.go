package targets

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/CautiousCapsLock/certsmith/internal/plugin"
)

// linuxRow is one place that uses a certificate, as the dialog shows it.
type linuxRow struct {
	Group   string   `json:"group"` // Apache | Tomcat
	Where   string   `json:"where"`
	Name    string   `json:"name"`
	Files   []string `json:"files"`
	Subject string   `json:"subject"`
	Expires string   `json:"expires"`
	Restart bool     `json:"restart"` // the service is restarted, not reloaded
	Why     string   `json:"why"`     // why it cannot be replaced; empty when it can
	Value   *binding `json:"value"`   // what is stored when it is ticked
	Rules   []string `json:"rules"`   // the commands it needs, for a sudo rule
	Create  []string `json:"create"`  // files that are not there yet and are created by the first deployment
}

type linuxFound struct {
	System string     `json:"system"`
	Rows   []linuxRow `json:"rows"`
	Notes  []string   `json:"notes"`
}

// findScript only reads, and needs no privilege. One line per thing found, tab separated.
const findScript = `PATH=$PATH:/usr/local/sbin:/usr/sbin:/sbin
[ -r /etc/os-release ] && (. /etc/os-release; printf 'os\t%s\n' "$PRETTY_NAME")
command -v systemctl >/dev/null 2>&1 && echo systemd
command -v openssl >/dev/null 2>&1 && echo openssl
for c in stat cat tee install rm setpriv systemctl docker apache2ctl apachectl httpd; do f=$(command -v $c) && printf 'bin\t%s\t%s\n' $c "$f"; done
for u in apache2 httpd; do systemctl is-active --quiet $u 2>/dev/null && printf 'apache\t%s\n' $u; done
for c in apache2ctl apachectl httpd; do command -v $c >/dev/null 2>&1 && printf 'ctl\t%s\n' $c; done
for d in /etc/apache2/ports.conf /etc/apache2/sites-enabled /etc/apache2/conf-enabled /etc/apache2/vhosts.d /etc/apache2/conf.d /etc/httpd/conf /etc/httpd/conf.d; do [ -e $d ] && printf 'conf\t%s\n' $d; done
for p in /proc/[0-9]*; do
  b=$(tr '\0' '\n' < $p/cmdline 2>/dev/null | sed -n 's/^-Dcatalina\.base=//p' | head -n 1)
  [ -n "$b" ] || continue
  u=$(sed -n 's#.*/\([^/]*\)\.service$#\1#p' $p/cgroup 2>/dev/null | head -n 1)
  printf 'tomcat\t%s\t%s\n' "$b" "$u"
done
# Gunicorn and Hypercorn: one line per process, its arguments separated by \037; workers are left out
for p in /proc/[0-9]*; do
  grep -qaE 'gunicorn|hypercorn' $p/cmdline 2>/dev/null || continue
  pp=$(sed -n 's/^PPid:[[:space:]]*//p' $p/status 2>/dev/null)
  grep -qaE 'gunicorn|hypercorn' /proc/$pp/cmdline 2>/dev/null && continue
  u=$(sed -n 's#.*/\([^/]*\)\.service$#\1#p' $p/cgroup 2>/dev/null | head -n 1)
  c=$(grep -oE 'docker[-/][0-9a-f]{64}' $p/cgroup 2>/dev/null | head -n 1 | grep -oE '[0-9a-f]{64}')
  [ -z "$c" ] || u=''
  printf 'py\t%s\t%s\t%s\t%s\n' "${p#/proc/}" "$u" "$(tr '\000\t\n' '\037  ' < $p/cmdline | head -c 4096)" "$c"
done
exit 0
`

func (linuxTarget) Test(ctx context.Context, cfg map[string]string) (string, error) {
	h, err := dialSSH(ctx, cfg)
	if err != nil {
		return "", err
	}
	defer h.close()
	if _, err := h.priv(ctx, "", nil, "true"); err != nil {
		// an account limited to the commands it needs may not run "true": that is for the deployment to find
		if strings.Contains(err.Error(), "sudo does not let") {
			return "connected as " + h.user + ". Sudo is limited to certain commands for this account.", nil
		}
		return "", fmt.Errorf("connected, but %w", err)
	}
	return "connected as " + h.user + ", and sudo works", nil
}

func (linuxTarget) Discover(ctx context.Context, cfg map[string]string) (any, error) {
	h, err := dialSSH(ctx, cfg)
	if err != nil {
		return nil, err
	}
	defer h.close()
	out, err := h.run(ctx, "sh", []string{"look for Apache and Tomcat"}, "sh -s", false, []byte(findScript))
	if err != nil {
		return nil, err
	}
	res := &linuxFound{Rows: []linuxRow{}, Notes: []string{}}
	var systemd, openssl bool
	var apache, ctl string
	var confs []string
	type tc struct{ base, unit string }
	type py struct{ pid, unit, cmd, container string }
	var pys []py
	var tomcats []tc
	seen := map[string]bool{}
	bins := map[string]string{}
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Split(l, "\t")
		switch {
		case f[0] == "systemd":
			systemd = true
		case f[0] == "openssl":
			openssl = true
		case f[0] == "bin" && len(f) == 3 && goodPath(f[2]):
			bins[f[1]] = f[2]
		case f[0] == "os" && len(f) == 2:
			res.System = f[1]
		case f[0] == "apache" && len(f) == 2 && apache == "":
			apache = f[1]
		case f[0] == "ctl" && len(f) == 2 && ctl == "":
			ctl = f[1]
		case f[0] == "conf" && len(f) == 2:
			confs = append(confs, f[1])
		case f[0] == "tomcat" && len(f) == 3 && !seen[f[1]]:
			seen[f[1]] = true
			tomcats = append(tomcats, tc{f[1], f[2]})
		case f[0] == "py" && len(f) == 5:
			pys = append(pys, py{f[1], f[2], f[3], f[4]})
		}
	}
	if !systemd {
		res.Notes = append(res.Notes, "This server does not use systemd, so its services cannot be reloaded from here.")
	}
	var found []binding
	why := map[string]string{}
	if apache != "" && len(confs) > 0 {
		// -s and || true: a file that cannot be read, or no match, is not a failure
		text, err := h.priv(ctx, "", nil, append([]string{"grep", "-RsHiE",
			`^[[:space:]]*(</?VirtualHost|ServerName|SSLCertificate(File|KeyFile|ChainFile))`}, confs...)...)
		if err != nil && len(text) == 0 && !strings.Contains(err.Error(), "failed with status") {
			return nil, fmt.Errorf("read Apache's configuration: %w", err)
		}
		bs, notes := apacheBindings(text, apache, ctl)
		found = append(found, bs...)
		res.Notes = append(res.Notes, notes...)
	}
	for _, t := range tomcats {
		base := path.Clean(t.base)
		file := base + "/conf/server.xml"
		if !goodPath(file) {
			res.Notes = append(res.Notes, "A Tomcat in "+base+" was found, but its path cannot be used.")
			continue
		}
		text, err := h.priv(ctx, "", nil, "cat", "--", file)
		if err != nil {
			res.Notes = append(res.Notes, "Tomcat in "+base+": "+err.Error())
			continue
		}
		conns, err := tomcatConnectors(text)
		if err != nil {
			res.Notes = append(res.Notes, "Tomcat in "+base+": "+err.Error())
			continue
		}
		if len(conns) == 0 {
			res.Notes = append(res.Notes, "Tomcat in "+base+" has no HTTPS connector with a certificate.")
		}
		for i, c := range conns {
			b := c.binding(base, file, i+1)
			b.Unit = t.unit
			id := b.ID
			if why[id] = c.unusable(); why[id] == "" {
				switch {
				case t.unit == "":
					why[id] = "This Tomcat was not started by a systemd service, so it cannot be restarted from here."
				case b.Alias != "" && !openssl:
					why[id] = "Its configuration names a key alias, which needs openssl on the server."
				}
			}
			found = append(found, b)
		}
	}
	known := map[string]bool{} // containers whose server was recognised
	for _, p := range pys {
		b, reason, note := h.pythonBinding(ctx, p.pid, p.unit, p.cmd, p.container)
		if note != "" {
			res.Notes = append(res.Notes, note)
			continue
		}
		why[b.ID] = reason
		found = append(found, b)
		if b.Container != "" {
			known[b.Container] = true
		}
	}
	var fromDocker []binding
	if bins["docker"] != "" {
		var notes []string
		fromDocker, notes = h.dockerFiles(ctx, known, why)
		found = append(found, fromDocker...)
		res.Notes = append(res.Notes, notes...)
	}
	// services entered by hand are shown again, with what their files hold now
	var earlier []binding
	if json.Unmarshal([]byte(cfg["bindings"]), &earlier) == nil {
		for _, b := range earlier {
			if b.Manual {
				found = append(found, b)
			}
		}
	}
	if apache == "" && len(tomcats) == 0 && len(pys) == 0 && len(fromDocker) == 0 {
		res.Notes = append(res.Notes, "No running Apache, Tomcat, Gunicorn or Hypercorn was found, nor certificate files in a Docker container's "+
			"folders. If a server reads its certificate from files anyway, add them under Enter the files yourself.")
	}
	for _, b := range found {
		row := h.describe(ctx, b, why[b.ID])
		for i, rule := range row.Rules {
			row.Rules[i] = h.sudoRule(rule, bins)
		}
		res.Rows = append(res.Rows, row)
	}
	return res, nil
}

// sudoRule turns "(root) cat -- /file" into a line for a sudoers file. Every argument is exact: there is no
// wildcard, so it allows that command on that file and nothing else.
func (h *sshHost) sudoRule(rule string, bins map[string]string) string {
	as, rest, _ := strings.Cut(rule, " ")
	prog, args, _ := strings.Cut(rest, " ")
	full := bins[prog]
	if full == "" {
		full = "/usr/bin/" + prog
	}
	tag := ""
	if h.sudo == "none" {
		tag = "NOPASSWD: "
	}
	return h.user + " ALL=" + as + " " + tag + full + " " + args
}

// describe finds the real files of a binding, who owns them, and what certificate is there now.
func (h *sshHost) describe(ctx context.Context, b binding, why string) linuxRow {
	r := linuxRow{Group: map[string]string{"apache": "Apache", "tomcat": "Tomcat", "gunicorn": "Gunicorn", "hypercorn": "Hypercorn", "files": "Files"}[b.Type],
		Where: b.Where, Name: b.Name, Why: why, Restart: b.Type != "apache" && (b.Type != "files" || b.Unit != "" || b.Container != "")}
	set := func(s string) {
		if r.Why == "" {
			r.Why = s
		}
	}
	for _, p := range []*string{&b.Key, &b.Cert, &b.Chain, &b.Keystore} {
		if *p == "" {
			continue
		}
		if !goodPath(*p) {
			r.Files = append(r.Files, *p)
			set("The path " + *p + " has characters that cannot be used.")
			continue
		}
		out, err := h.priv(ctx, "", nil, "readlink", "-f", "--", *p)
		real := strings.TrimSpace(string(out))
		if err != nil {
			// a file that is not there yet, in a folder that is: it is created by the first deployment
			if dout, derr := h.priv(ctx, "", nil, "readlink", "-f", "--", path.Dir(*p)); derr == nil {
				real, err = path.Join(strings.TrimSpace(string(dout)), path.Base(*p)), nil
			}
		}
		if err != nil || !goodPath(real) {
			r.Files = append(r.Files, *p)
			set(*p + " could not be found.")
			continue
		}
		if strings.HasPrefix(real, "/etc/letsencrypt/") {
			set("Certbot manages this file and would overwrite it. Point the service at another file first.")
		}
		*p = real
		r.Files = append(r.Files, real)
		as, create, err := h.writerOf(ctx, real)
		if err != nil {
			set(err.Error())
			continue
		}
		r.Rules = append(r.Rules, "(root) stat -c %f/%u/%U -- "+strings.Join(ancestors(real), " "), asRule(as, "cat -- "+real), asRule(as, "tee -- "+real))
		if strings.HasPrefix(as, "#") {
			where := real
			if create {
				where = path.Dir(real)
			}
			r.Rules = append(r.Rules, "(root) stat -c %g -- "+where)
		}
		if create {
			r.Create = append(r.Create, real)
			r.Rules = append(r.Rules, "(root) stat -c %f/%u/%U -- "+strings.Join(ancestors(real)[1:], " "),
				asRule(as, "install -m "+newMode(b, *p)+" /dev/null "+real), asRule(as, "rm -f -- "+real))
		}
	}
	if b.ServerXML != "" {
		r.Rules = append(r.Rules, "(root) cat -- "+b.ServerXML)
	}
	if b.Type == "apache" {
		r.Rules = append(r.Rules, "(root) "+b.Ctl+" -t", "(root) systemctl reload "+b.Unit)
	} else if b.Container != "" {
		r.Rules = append(r.Rules, "(root) docker restart "+b.Container, "(root) docker inspect -f {{.State.Running}} "+b.Container)
	} else if b.Type == "gunicorn" {
		r.Rules = append(r.Rules, "(root) systemctl reload-or-restart "+b.Unit)
	} else if b.Unit != "" {
		r.Rules = append(r.Rules, "(root) systemctl restart "+b.Unit)
	}
	if b.Cert != "" && goodPath(b.Cert) {
		if text, err := h.priv(ctx, "", nil, "cat", "--", b.Cert); err == nil {
			for p, rest := pem.Decode(text); p != nil; p, rest = pem.Decode(rest) {
				if p.Type == "CERTIFICATE" {
					if c, err := x509.ParseCertificate(p.Bytes); err == nil {
						r.Subject, r.Expires = c.Subject.CommonName, c.NotAfter.UTC().Format("2006-01-02")
						if r.Subject == "" && len(c.DNSNames) > 0 {
							r.Subject = c.DNSNames[0]
						}
					}
					break
				}
			}
		}
	}
	if r.Why == "" {
		if err := b.check(); err != nil {
			r.Why = err.Error()
		} else {
			r.Value = &b
		}
	}
	return r
}

// ---- Apache --------------------------------------------------------------------------------------

var (
	apacheLine = regexp.MustCompile(`(?i)^(.*?):\s*(</?VirtualHost|ServerName|SSLCertificateFile|SSLCertificateKeyFile|SSLCertificateChainFile)\b\s*(.*)$`)
	vhostPort  = regexp.MustCompile(`:(\d+)\s*>?\s*$`)
)

// apacheBindings reads the output of grep -H over Apache's configuration: the certificate settings of each
// virtual host, in file order.
func apacheBindings(text []byte, unit, ctl string) ([]binding, []string) {
	var out []binding
	var notes []string
	seen := map[string]bool{}
	file, in, name, port := "", false, "", "443"
	var certs, keys []string
	chain := ""
	flush := func() {
		for i, c := range certs {
			b := binding{Type: "apache", Unit: unit, Ctl: ctl, Cert: c, Chain: chain, Port: port, Name: name}
			if i < len(keys) && keys[i] != c {
				b.Key = keys[i]
			}
			site := name
			if site == "" {
				site = path.Base(file)
			}
			b.Where = "Apache " + site + ":" + port
			b.ID = "apache|" + file + "|" + site + "|" + port + "|" + c
			if strings.Contains(c+b.Key+chain, "$") {
				notes = append(notes, b.Where+" uses a variable in a certificate path, so it is not listed.")
				continue
			}
			if !seen[b.ID] {
				seen[b.ID] = true
				out = append(out, b)
			}
		}
		certs, keys, chain, name, port = nil, nil, "", "", "443"
	}
	for _, l := range strings.Split(string(text), "\n") {
		m := apacheLine.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		if m[1] != file {
			flush()
			file, in = m[1], false
		}
		v := strings.Trim(strings.TrimSpace(m[3]), `"'`)
		switch strings.ToLower(m[2]) {
		case "<virtualhost":
			flush()
			in = true
			if p := vhostPort.FindStringSubmatch(v); p != nil {
				port = p[1]
			}
		case "</virtualhost":
			flush()
			in = false
		case "servername":
			if in {
				v = strings.TrimPrefix(strings.TrimPrefix(v, "https://"), "http://")
				name, _, _ = strings.Cut(v, ":")
			}
		case "sslcertificatefile":
			certs = append(certs, v)
		case "sslcertificatekeyfile":
			keys = append(keys, v)
		case "sslcertificatechainfile":
			chain = v
		}
	}
	flush()
	return out, notes
}

// ---- Tomcat --------------------------------------------------------------------------------------

// connector is one certificate setting in server.xml.
type connector struct {
	port, host                string
	cert, key, chain          string
	keystore, password, alias string
	keyPassword, storeType    string
}

func (c connector) unusable() string {
	if c.keystore == "" {
		return ""
	}
	switch t := strings.ToUpper(c.storeType); {
	case t != "" && t != "JKS" && t != "PKCS12":
		return "Its keystore is of type " + c.storeType + ", which cannot be written."
	case strings.Contains(c.password, "${") || strings.ContainsAny(c.password, "\r\n"):
		return "The keystore's password is not written in server.xml, so the keystore cannot be made."
	case c.keyPassword != "" && c.keyPassword != c.password:
		return "The key has a password different from the keystore's, which cannot be written."
	}
	return ""
}

func (c connector) binding(base, file string, n int) binding {
	abs := func(p string) string {
		if p == "" {
			return ""
		}
		p = strings.NewReplacer("${catalina.base}", base, "${catalina.home}", base).Replace(strings.TrimPrefix(p, "file:"))
		if !strings.HasPrefix(p, "/") {
			p = base + "/" + p
		}
		return path.Clean(p)
	}
	b := binding{Type: "tomcat", Port: c.port, ServerXML: file, Connector: n, Where: "Tomcat " + path.Base(base) + ":" + c.port}
	if c.host != "" && c.host != "_default_" && !strings.HasPrefix(c.host, "*") {
		b.Name = c.host
		b.Where += " " + c.host
	}
	if c.keystore != "" {
		b.Keystore, b.Alias = abs(c.keystore), c.alias
	} else {
		b.Cert, b.Key, b.Chain = abs(c.cert), abs(c.key), abs(c.chain)
		if b.Key == b.Cert {
			b.Key = ""
		}
		b.ServerXML, b.Connector = "", 0
	}
	b.ID = fmt.Sprintf("tomcat|%s|%d|%s", file, n, c.port)
	return b
}

// tomcatConnectors lists the certificate settings of the HTTPS connectors, in file order: the current form
// (Certificate inside SSLHostConfig) and the older attributes on the Connector itself.
func tomcatConnectors(text []byte) ([]connector, error) {
	d := xml.NewDecoder(bytes.NewReader(text))
	d.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	attrs := func(e xml.StartElement) map[string]string {
		m := map[string]string{}
		for _, a := range e.Attr {
			m[strings.ToLower(a.Name.Local)] = a.Value
		}
		return m
	}
	var out []connector
	var port, host string
	ssl, nested := false, 0
	var legacy connector
	for {
		t, err := d.Token()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, errors.New("server.xml cannot be read")
		}
		switch e := t.(type) {
		case xml.StartElement:
			a := attrs(e)
			switch e.Name.Local {
			case "Connector":
				port, host, nested = a["port"], "", 0
				ssl = strings.EqualFold(a["sslenabled"], "true")
				legacy = connector{port: port, cert: a["sslcertificatefile"], key: a["sslcertificatekeyfile"], chain: a["sslcertificatechainfile"],
					keystore: a["keystorefile"], password: a["keystorepass"], alias: a["keyalias"], keyPassword: a["keypass"], storeType: a["keystoretype"]}
				if legacy.password == "" {
					legacy.password = a["keypass"]
				}
			case "SSLHostConfig":
				host = a["hostname"]
			case "Certificate":
				c := connector{port: port, host: host, cert: a["certificatefile"], key: a["certificatekeyfile"], chain: a["certificatechainfile"],
					keystore: a["certificatekeystorefile"], password: a["certificatekeystorepassword"], alias: a["certificatekeyalias"],
					keyPassword: a["certificatekeypassword"], storeType: a["certificatekeystoretype"]}
				nested++
				out = addConnector(out, c, ssl)
			}
		case xml.EndElement:
			if e.Name.Local == "Connector" {
				if nested == 0 {
					out = addConnector(out, legacy, ssl)
				}
				ssl = false
			}
		}
	}
}

func addConnector(out []connector, c connector, ssl bool) []connector {
	if !ssl || (c.cert == "" && c.keystore == "") {
		return out
	}
	if _, err := strconv.Atoi(c.port); err != nil {
		return out
	}
	if c.cert != "" {
		c.keystore = "" // PEM files win over a keystore, as they do in Tomcat
	} else if c.password == "" {
		c.password = "changeit" // Tomcat's own default
	}
	return append(out, c)
}

var _ plugin.Discoverer = linuxTarget{}

// ---- certificate files in Docker containers ------------------------------------------------------------

// dockerFiles finds, in running containers whose server was not recognised, the certificate files in the
// folders mounted into them from this server: a server started from its own code (Hypercorn run by the
// application, Uvicorn, anything else) reads them from there. Each certificate is paired with the key file
// beside it; replacing them restarts the container. Only reads.
func (h *sshHost) dockerFiles(ctx context.Context, known map[string]bool, why map[string]string) ([]binding, []string) {
	out, err := h.priv(ctx, "", nil, "docker", "ps", "-q", "--no-trunc")
	if err != nil {
		return nil, []string{"Docker containers could not be listed: " + err.Error()}
	}
	var found []binding
	var notes []string
	ids := strings.Fields(string(out))
	if len(ids) > 30 {
		ids, notes = ids[:30], append(notes, "Only the first 30 Docker containers were looked at.")
	}
	for _, id := range ids {
		ct, err := h.inspectContainer(ctx, id)
		if err != nil || known[ct.name] {
			continue
		}
		var dirs []string
		for _, m := range ct.mounts {
			if goodPath(m.src) && m.src != "/" && !strings.HasSuffix(m.src, ".sock") {
				dirs = append(dirs, m.src)
			}
		}
		if len(dirs) == 0 {
			continue
		}
		args := append([]string{"find"}, dirs...)
		args = append(args, "-maxdepth", "4", "-type", "f", "-size", "-65k", "(", "-name", "*.pem", "-o", "-name", "*.crt",
			"-o", "-name", "*.cer", "-o", "-name", "*.key", ")", "-print0")
		list, _ := h.priv(ctx, "", nil, args...) // a folder that cannot be read is not a failure
		// NUL-separated: a file name with a space or a new line in it, which a container can make,
		// must not become two paths, one of them outside the container's folders
		var files []string
		for _, p := range strings.Split(string(list), "\x00") {
			if p != "" && underAny(p, dirs) {
				files = append(files, p)
			}
		}
		bs := h.pairFiles(ctx, ct, files, why)
		found = append(found, bs...)
	}
	return found, notes
}

var chainName = regexp.MustCompile(`(?i)^(ca|chain|bundle|root|cacert|rootca|intermediate)([^a-z]|$)|[^a-z](ca|chain|bundle|root)\.(pem|crt|cer)$`)

func keyFile(p string) bool {
	b := strings.ToLower(path.Base(p))
	return strings.HasSuffix(b, ".key") || (strings.HasSuffix(b, ".pem") && strings.Contains(b, "key"))
}

// pairFiles turns the files found in one container into services: each server certificate (not a CA's), with
// its key: the one named like it, or the only key in its folder, or none where the file holds the key too.
func (h *sshHost) pairFiles(ctx context.Context, ct *dockerContainer, files []string, why map[string]string) []binding {
	keys := map[string][]string{}
	var certs []string
	for _, f := range files {
		if !goodPath(f) {
			continue
		}
		if keyFile(f) {
			keys[path.Dir(f)] = append(keys[path.Dir(f)], f)
		} else {
			certs = append(certs, f)
		}
	}
	port := ""
	switch {
	case ct.hostNetwork || ct.ports["443"] != "":
		port = ct.hostPort("443")
	case len(ct.ports) == 1:
		for _, hp := range ct.ports {
			port = hp
		}
	}
	var out []binding
	for _, c := range certs {
		if len(out) >= 10 {
			break
		}
		text, err := h.priv(ctx, "", nil, "cat", "--", c)
		if err != nil {
			continue
		}
		var blk *pem.Block
		for p, rest := pem.Decode(text); p != nil; p, rest = pem.Decode(rest) {
			if p.Type == "CERTIFICATE" {
				blk = p
				break
			}
		}
		if blk == nil {
			continue
		}
		leaf, err := x509.ParseCertificate(blk.Bytes)
		// a CA's certificate or a chain file is not what the server presents. A self-signed certificate made
		// with openssl req -x509 is marked as a CA too, and is often exactly that, so it is kept
		if err != nil || chainName.MatchString(path.Base(c)) || (leaf.IsCA && !bytes.Equal(leaf.RawSubject, leaf.RawIssuer)) {
			continue
		}
		b := binding{Type: "files", Container: ct.name, Cert: c, Port: port}
		stem := strings.TrimSuffix(strings.TrimSuffix(path.Base(c), path.Ext(c)), ".crt")
		near := keys[path.Dir(c)]
		for _, k := range near {
			kb := path.Base(k)
			if kb == stem+".key" || kb == stem+"-key.pem" || kb == stem+".key.pem" || kb == stem+"_key.pem" {
				b.Key = k
			}
		}
		switch {
		case b.Key != "":
		case len(near) == 1:
			b.Key = near[0]
		case bytes.Contains(text, []byte("PRIVATE KEY-----")):
		default:
			for _, k := range near {
				if path.Base(k) == "privkey.pem" {
					b.Key = k
				}
			}
		}
		b.Where = "Docker container " + ct.name
		if port != "" {
			b.Where += ":" + port
		}
		b.ID = "files|" + ct.name + "|" + c
		if b.Key == "" && !bytes.Contains(text, []byte("PRIVATE KEY-----")) {
			why[b.ID] = "No key file could be matched with it. Enter the files yourself, naming the key."
		}
		out = append(out, b)
	}
	return out
}

// underAny tells whether p is one of dirs or inside one of them.
func underAny(p string, dirs []string) bool {
	for _, d := range dirs {
		d = strings.TrimSuffix(d, "/")
		if p == d || strings.HasPrefix(p, d+"/") {
			return true
		}
	}
	return false
}
