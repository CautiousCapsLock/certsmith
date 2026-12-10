package targets

import (
	"context"
	"encoding/json"
	"errors"
	"path"
	"regexp"
	"strings"
)

// dockerContainer is what is needed of a container: its name, where it starts, which folders of this server
// are mounted where in it, and which of its ports are published on this server.
type dockerContainer struct {
	name, workDir string
	mounts        []struct{ src, dst string }
	ports         map[string]string // its port -> this server's port
	hostNetwork   bool
}

func (h *sshHost) inspectContainer(ctx context.Context, id string) (*dockerContainer, error) {
	if len(id) != 64 || strings.Trim(id, "0123456789abcdef") != "" {
		return nil, errors.New("not a container id")
	}
	out, err := h.priv(ctx, "", nil, "docker", "inspect", "--", id)
	if err != nil {
		return nil, err
	}
	var got []struct {
		Name   string
		Config struct{ WorkingDir string }
		Mounts []struct {
			Type, Source, Destination string
		}
		HostConfig      struct{ NetworkMode string }
		NetworkSettings struct {
			Ports map[string][]struct{ HostPort string }
		}
	}
	if json.Unmarshal(out, &got) != nil || len(got) != 1 {
		return nil, errors.New("docker answered unexpectedly")
	}
	g := got[0]
	c := &dockerContainer{name: strings.TrimPrefix(g.Name, "/"), workDir: g.Config.WorkingDir, ports: map[string]string{},
		hostNetwork: g.HostConfig.NetworkMode == "host"}
	if c.workDir == "" {
		c.workDir = "/"
	}
	if !containerRe.MatchString(c.name) {
		return nil, errors.New("the container's name cannot be used")
	}
	for _, m := range g.Mounts {
		if (m.Type == "bind" || m.Type == "volume") && strings.HasPrefix(m.Source, "/") {
			c.mounts = append(c.mounts, struct{ src, dst string }{path.Clean(m.Source), path.Clean(m.Destination)})
		}
	}
	for k, v := range g.NetworkSettings.Ports {
		if p, ok := strings.CutSuffix(k, "/tcp"); ok && len(v) > 0 && v[0].HostPort != "" {
			c.ports[p] = v[0].HostPort
		}
	}
	return c, nil
}

// hostPath is where a path inside the container is on this server: under the deepest folder mounted there.
func (c *dockerContainer) hostPath(p string) (string, bool) {
	p = path.Clean(p)
	best, out := -1, ""
	for _, m := range c.mounts {
		if (p == m.dst || strings.HasPrefix(p, strings.TrimSuffix(m.dst, "/")+"/")) && len(m.dst) > best {
			best, out = len(m.dst), path.Join(m.src, strings.TrimPrefix(p, m.dst))
		}
	}
	return out, best >= 0
}

// hostPort is the port of this server that reaches the container's port, where it is published.
func (c *dockerContainer) hostPort(p string) string {
	if c.hostNetwork {
		return p
	}
	if hp := c.ports[p]; hp != "" {
		return hp
	}
	return p // not published: the check after deploying then says it could not be reached
}

// Gunicorn and Hypercorn serve TLS from a certificate and key file named on their command line or in their
// configuration file. Both are read here; the command line wins, as it does in both servers.

var (
	pyCertRe = regexp.MustCompile(`(?m)^\s*certfile\s*=\s*["']([^"']+)["']`)
	pyKeyRe  = regexp.MustCompile(`(?m)^\s*keyfile\s*=\s*["']([^"']+)["']`)
	pyBindRe = regexp.MustCompile(`(?m)^\s*bind\s*=\s*\[?\s*["']([^"']+)["']`)
)

type pyArgs struct {
	kind                   string // gunicorn | hypercorn
	cert, key, config      string
	binds                  []string
	defaultConfigInWorkDir bool
}

// parsePyCmd reads a process's arguments, given separated by \037. It answers nothing for a process that is
// not Gunicorn or Hypercorn.
func parsePyCmd(cmd string) (pyArgs, bool) {
	return parsePyArgv(strings.Split(strings.TrimRight(cmd, "\x1f"), "\x1f"))
}

func parsePyArgv(argv []string) (pyArgs, bool) {
	// A shell running the server ("sh -c 'cd /app && exec hypercorn ...'", as a Dockerfile's CMD in shell
	// form is run): the command that starts the server is read out of the script
	if len(argv) >= 3 && shells[path.Base(argv[0])] && argv[1] == "-c" {
		argv = serverCommand(argv[2])
	}
	var a pyArgs
	start := -1
	for i, s := range argv {
		base := strings.TrimRight(path.Base(s), "0123456789.") // gunicorn3, hypercorn
		if base == "gunicorn" || base == "hypercorn" {
			a.kind, start = base, i+1
			break
		}
		if s == "-m" && i+1 < len(argv) && (argv[i+1] == "gunicorn" || argv[i+1] == "hypercorn") {
			a.kind, start = argv[i+1], i+2
			break
		}
	}
	if start < 0 {
		return a, false
	}
	args := argv[start:]
	val := func(i int, flag string) (string, int, bool) {
		s := args[i]
		if v, ok := strings.CutPrefix(s, flag+"="); ok {
			return v, i, true
		}
		if s == flag && i+1 < len(args) {
			return args[i+1], i + 1, true
		}
		return "", i, false
	}
	for i := 0; i < len(args); i++ {
		for _, f := range []struct {
			flags []string
			set   func(string)
		}{
			{[]string{"--certfile"}, func(v string) { a.cert = v }},
			{[]string{"--keyfile"}, func(v string) { a.key = v }},
			{[]string{"-c", "--config"}, func(v string) { a.config = v }},
			{[]string{"-b", "--bind"}, func(v string) { a.binds = append(a.binds, v) }},
		} {
			for _, fl := range f.flags {
				if v, j, ok := val(i, fl); ok {
					f.set(v)
					i = j
				}
			}
		}
	}
	// Gunicorn reads ./gunicorn.conf.py when it is given no configuration
	a.defaultConfigInWorkDir = a.kind == "gunicorn" && a.config == ""
	return a, true
}

// pyPort is the port of the first address the server listens on with TLS: 8000 by default in both.
func pyPort(binds []string) string {
	for _, b := range binds {
		if strings.HasPrefix(b, "unix:") || strings.HasPrefix(b, "fd://") {
			continue
		}
		if i := strings.LastIndexByte(b, ':'); i >= 0 {
			return b[i+1:]
		}
	}
	return "8000"
}

// pythonBinding describes one Gunicorn or Hypercorn. A note instead means there is nothing to replace.
func (h *sshHost) pythonBinding(ctx context.Context, pid, unit, cmd, container string) (binding, string, string) {
	a, ok := parsePyCmd(cmd)
	if !ok {
		return binding{}, "", ""
	}
	label := map[string]string{"gunicorn": "Gunicorn", "hypercorn": "Hypercorn"}[a.kind]
	// relative paths are relative to where the server was started
	wd := ""
	var ct *dockerContainer
	if container != "" {
		var err error
		if ct, err = h.inspectContainer(ctx, container); err != nil {
			return binding{}, "", label + " runs in a Docker container that cannot be looked at: " + err.Error()
		}
		wd = ct.workDir
	} else if out, err := h.priv(ctx, "", nil, "readlink", "-f", "--", "/proc/"+pid+"/cwd"); err == nil {
		wd = strings.TrimSpace(string(out))
	}
	inImage := false
	abs := func(p string) string {
		if p != "" && !strings.HasPrefix(p, "/") {
			if wd == "" {
				return ""
			}
			p = path.Join(wd, p)
		}
		if ct == nil || p == "" {
			return p
		}
		host, ok := ct.hostPath(p)
		if !ok {
			inImage = true
		}
		return host
	}
	conf := a.config
	if strings.HasPrefix(conf, "python:") {
		conf = "" // a module: its settings cannot be read safely
	}
	conf = strings.TrimPrefix(conf, "file:")
	if a.defaultConfigInWorkDir {
		conf = "gunicorn.conf.py"
	}
	if conf = abs(conf); conf != "" && goodPath(conf) {
		if text, err := h.priv(ctx, "", nil, "cat", "--", conf); err == nil {
			if m := pyCertRe.FindSubmatch(text); m != nil && a.cert == "" {
				a.cert = string(m[1])
			}
			if m := pyKeyRe.FindSubmatch(text); m != nil && a.key == "" {
				a.key = string(m[1])
			}
			if m := pyBindRe.FindSubmatch(text); m != nil && len(a.binds) == 0 {
				a.binds = []string{string(m[1])}
			}
		}
	}
	if a.cert == "" {
		return binding{}, "", label + " (process " + pid + ") serves without TLS here, or its certificate is set in a way that cannot be read."
	}
	inImage = false // only the certificate files count: a configuration file inside the image is fine
	b := binding{Type: a.kind, Unit: unit, Port: pyPort(a.binds), Cert: abs(a.cert), Key: abs(a.key)}
	if b.Key == b.Cert {
		b.Key = ""
	}
	name := unit
	if ct != nil {
		b.Unit, b.Container, name = "", ct.name, "container "+ct.name
		b.Port = ct.hostPort(b.Port)
	} else if name == "" {
		name = "process " + pid
	}
	b.Where = label + " " + name + ":" + b.Port
	b.ID = a.kind + "|" + name + "|" + b.Cert
	why := ""
	switch {
	case inImage:
		why = "Its certificate is inside the container's image, not in a folder mounted from this server, so a new one would be lost when the container is restarted. Mount the folder from the server."
	case ct != nil:
	case unit == "":
		why = "This " + label + " was not started by a systemd service, so it cannot be reloaded from here."
	case b.Cert == "" || (a.key != "" && b.Key == ""):
		why = "Its certificate files are given relative to a folder that cannot be read."
	}
	return b, why, ""
}

var shells = map[string]bool{"sh": true, "bash": true, "dash": true, "ash": true}

// serverCommand is the simple command in a shell script that starts Gunicorn or Hypercorn, split into words
// as the shell would: quotes, backslashes, "exec" and VAR=value prefixes are handled; anything the script
// does around it (cd, &&, ;) is left out. It is nil when there is none.
func serverCommand(script string) []string {
	var cmds [][]string
	var cur []string
	var word strings.Builder
	inWord := false
	end := func() {
		if inWord {
			cur = append(cur, word.String())
			word.Reset()
			inWord = false
		}
	}
	split := func() {
		end()
		if len(cur) > 0 {
			cmds = append(cmds, cur)
			cur = nil
		}
	}
	for i := 0; i < len(script); i++ {
		c := script[i]
		switch {
		case c == '\'':
			j := strings.IndexByte(script[i+1:], '\'')
			if j < 0 {
				return nil
			}
			word.WriteString(script[i+1 : i+1+j])
			inWord, i = true, i+1+j
		case c == '"':
			i++
			for ; i < len(script) && script[i] != '"'; i++ {
				if script[i] == '\\' && i+1 < len(script) {
					i++
				}
				word.WriteByte(script[i])
			}
			if i >= len(script) {
				return nil
			}
			inWord = true
		case c == '\\' && i+1 < len(script):
			i++
			word.WriteByte(script[i])
			inWord = true
		case c == ';' || c == '&' || c == '|' || c == '\n':
			split()
		case c == ' ' || c == '\t':
			end()
		default:
			word.WriteByte(c)
			inWord = true
		}
	}
	split()
	for _, cmd := range cmds {
		for len(cmd) > 0 && (cmd[0] == "exec" || (strings.Contains(cmd[0], "=") && !strings.HasPrefix(cmd[0], "-"))) {
			cmd = cmd[1:]
		}
		if _, ok := parsePyArgv(cmd); ok {
			return cmd
		}
	}
	return nil
}
