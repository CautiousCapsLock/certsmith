// Package dns registers the DNS-01 provider plugins.
package dns

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/providers/dns"
	"github.com/go-acme/lego/v5/providers/dns/cloudflare"

	"github.com/CautiousCapsLock/certsmith/internal/plugin"
)

func init() {
	plugin.RegisterDNS(cloudflareProvider{})
	plugin.RegisterDNS(legoProvider{})
	for _, s := range simpleProviders {
		plugin.RegisterDNS(s)
	}
}

type cloudflareProvider struct{}

func (cloudflareProvider) Descriptor() plugin.Descriptor {
	return plugin.Descriptor{
		Kind:  "cloudflare",
		Label: "Cloudflare",
		Help:  "Use a scoped API token with Zone:DNS:Edit on the zones you issue for (plus Zone:Zone:Read unless you also set a zone token).",
		Fields: []plugin.Field{
			{Key: "api_token", Label: "API token", Type: "password", Required: true, Secret: true},
			{Key: "zone_token", Label: "Zone token (optional)", Type: "password", Secret: true,
				Help: "Separate token with only Zone:Read, if you prefer to split permissions."},
			{Key: "ttl", Label: "TTL (seconds)", Type: "number", Default: "120"},
			{Key: "propagation_seconds", Label: "Propagation timeout (seconds)", Type: "number", Default: "300",
				Help: "The most CertSmith waits for the record to appear. It continues as soon as it does, so a long limit costs nothing when DNS is quick."},
		},
	}
}

func (cloudflareProvider) Solver(cfg map[string]string) (challenge.Provider, error) {
	c := cloudflare.NewDefaultConfig()
	c.AuthToken = cfg["api_token"]
	c.ZoneToken = cfg["zone_token"]
	if v, err := strconv.Atoi(cfg["ttl"]); err == nil && v >= 120 {
		c.TTL = v
	}
	if v, err := strconv.Atoi(cfg["propagation_seconds"]); err == nil && v > 0 {
		c.PropagationTimeout = time.Duration(v) * time.Second
	}
	return cloudflare.NewDNSProviderConfig(c)
}

// legoProvider exposes every other lego DNS provider by code name. Credentials
// are supplied as the environment variables that provider documents.
type legoProvider struct{}

func (legoProvider) Descriptor() plugin.Descriptor {
	return plugin.Descriptor{
		Kind:  "lego",
		Label: "Other (any lego provider)",
		Help:  "Covers 190+ providers. See go-acme.github.io/lego/dns for the provider code and the environment variables it needs.",
		Fields: []plugin.Field{
			{Key: "provider", Label: "Provider code", Type: "text", Required: true,
				Help: "For example hostinger, infomaniak, selectel, yandex360."},
			{Key: "env", Label: "Environment variables", Type: "textarea", Required: true, Secret: true,
				Help: "One KEY=VALUE per line, exactly as the lego docs list them. Give each value itself: variables ending in _FILE, which read a file on this server, are not accepted, nor are the exec and manual providers."},
		},
	}
}

func (legoProvider) Solver(cfg map[string]string) (challenge.Provider, error) {
	env := map[string]string{}
	for _, line := range strings.Split(cfg["env"], "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("bad environment line %q (want KEY=VALUE)", line)
		}
		k = strings.TrimSpace(k)
		if err := checkLegoEnvName(k); err != nil {
			return nil, err
		}
		env[k] = strings.TrimSpace(v)
	}
	code := strings.TrimSpace(cfg["provider"])
	if refusedLegoCodes[strings.ToLower(code)] {
		return nil, fmt.Errorf("the provider code %q is not offered: it runs a program or waits for a person instead of calling a DNS API", code)
	}
	return withEnv(env, func() (challenge.Provider, error) { return dns.NewDNSChallengeProviderByName(code) })
}

// refusedLegoCodes are lego providers that are not DNS APIs: "exec" runs a program on this server,
// which local commands being off must rule out, and "manual" waits for someone at a terminal.
var refusedLegoCodes = map[string]bool{"exec": true, "manual": true}

// checkLegoEnvName keeps the free-form variables to what a lego provider reads. lego reads a
// variable ending in _FILE as the path of a file holding the value, which would send a server file,
// such as the master key, to the provider's API; and the variables are set in the whole process, so
// names that steer the process or its children are refused too.
func checkLegoEnvName(k string) error {
	ok := k != ""
	for _, r := range k {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_') {
			ok = false
		}
	}
	if !ok {
		return fmt.Errorf("bad environment variable name %q (want capital letters, digits and _)", k)
	}
	upper := strings.ToUpper(k)
	switch {
	case strings.HasSuffix(upper, "_FILE"):
		return fmt.Errorf("%s: variables ending in _FILE read a file on this server, so they are not accepted; give the value itself", k)
	case strings.HasPrefix(upper, "CERTSMITH_"), strings.HasPrefix(upper, "LD_"),
		strings.HasPrefix(upper, "SSL_"), strings.HasSuffix(upper, "_PROXY"),
		upper == "PATH", upper == "HOME", upper == "TMPDIR", upper == "SHELL", upper == "USER",
		upper == "GODEBUG", upper == "GOGC", upper == "GOMAXPROCS", upper == "GOMEMLIMIT", upper == "GOTRACEBACK":
		return fmt.Errorf("%s is not a DNS provider setting, so it is not accepted", k)
	}
	return nil
}

// envMu serialises the temporary environment changes lego providers require:
// they read credentials from the process environment when constructed.
var envMu sync.Mutex

// withEnv sets the variables, runs build, then restores the previous environment.
func withEnv(env map[string]string, build func() (challenge.Provider, error)) (challenge.Provider, error) {
	envMu.Lock()
	defer envMu.Unlock()
	for k, v := range env {
		old, had := os.LookupEnv(k)
		defer func() {
			if had {
				os.Setenv(k, old)
			} else {
				os.Unsetenv(k)
			}
		}()
		os.Setenv(k, v)
	}
	return build()
}
