package targets

import (
	"context"
	"path"
	"regexp"
	"strings"
)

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
	argv := strings.Split(strings.TrimRight(cmd, "\x1f"), "\x1f")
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
func (h *sshHost) pythonBinding(ctx context.Context, pid, unit, cmd string) (binding, string, string) {
	a, ok := parsePyCmd(cmd)
	if !ok {
		return binding{}, "", ""
	}
	label := map[string]string{"gunicorn": "Gunicorn", "hypercorn": "Hypercorn"}[a.kind]
	// relative paths are relative to where the server was started
	wd := ""
	if out, err := h.priv(ctx, "", nil, "readlink", "-f", "--", "/proc/"+pid+"/cwd"); err == nil {
		wd = strings.TrimSpace(string(out))
	}
	abs := func(p string) string {
		if p == "" || strings.HasPrefix(p, "/") {
			return p
		}
		if wd == "" {
			return ""
		}
		return path.Join(wd, p)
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
	b := binding{Type: a.kind, Unit: unit, Port: pyPort(a.binds), Cert: abs(a.cert), Key: abs(a.key)}
	if b.Key == b.Cert {
		b.Key = ""
	}
	name := unit
	if name == "" {
		name = "process " + pid
	}
	b.Where = label + " " + name + ":" + b.Port
	b.ID = a.kind + "|" + name + "|" + b.Cert
	why := ""
	switch {
	case unit == "":
		why = "This " + label + " was not started by a systemd service, so it cannot be reloaded from here."
	case b.Cert == "" || (a.key != "" && b.Key == ""):
		why = "Its certificate files are given relative to a folder that cannot be read."
	}
	return b, why, ""
}
