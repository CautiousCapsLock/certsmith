package acme

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/go-acme/lego/v5/challenge/dns01"
	"github.com/miekg/dns"
	"golang.org/x/net/publicsuffix"
)

// Some networks answer DNS for a domain themselves: a router whose local domain is the real one (split DNS),
// often while also catching every query sent to 1.1.1.1 or 8.8.8.8. Asked for the domain's zone (its SOA),
// such a network gives nothing, and the search climbs to the public suffix: lego then asks the DNS provider
// for a zone called "co.uk". CertSmith asks local DNS first, and only when its answer cannot be right asks
// over DNS-over-HTTPS instead, which a network cannot answer for in passing, through a relay on this machine
// for the length of one issuance.

// dohEndpoints are asked in turn. A variable so that tests can use their own.
var dohEndpoints = []string{"https://cloudflare-dns.com/dns-query", "https://dns.google/dns-query"}

var dohClient = &http.Client{Timeout: 8 * time.Second}

// localDNS is what "this network's DNS" means: nil is the system's own. A variable so that tests can stand in.
var localDNS []string

// dohExchange asks one question over DNS-over-HTTPS (RFC 8484).
func dohExchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	m := q.Copy()
	m.Id = 0 // as RFC 8484 asks, so that answers can be cached
	wire, err := m.Pack()
	if err != nil {
		return nil, err
	}
	var last error
	for _, url := range dohEndpoints {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(wire))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		resp, err := dohClient.Do(req)
		if err != nil {
			last = err
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK {
			last = fmt.Errorf("%s answered HTTP %d", url, resp.StatusCode)
			continue
		}
		var r dns.Msg
		if err := r.Unpack(body); err != nil {
			last = err
			continue
		}
		r.Id = q.Id
		return &r, nil
	}
	return nil, last
}

// dohRelay is a DNS server on 127.0.0.1 that answers every question over DNS-over-HTTPS.
type dohRelay struct {
	addr     string
	udp, tcp *dns.Server
}

func startDoHRelay(ctx context.Context) (*dohRelay, error) {
	h := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		r, err := dohExchange(ctx, q)
		if err != nil {
			r = new(dns.Msg)
			r.SetRcode(q, dns.RcodeServerFailure)
		}
		_ = w.WriteMsg(r)
	})
	for i := 0; i < 5; i++ {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		_, port, _ := net.SplitHostPort(pc.LocalAddr().String())
		ln, err := net.Listen("tcp", "127.0.0.1:"+port) // the same port: lego retries a long answer over TCP
		if err != nil {
			pc.Close()
			continue
		}
		r := &dohRelay{addr: "127.0.0.1:" + port, udp: &dns.Server{PacketConn: pc, Handler: h}, tcp: &dns.Server{Listener: ln, Handler: h}}
		go func() { _ = r.udp.ActivateAndServe() }()
		go func() { _ = r.tcp.ActivateAndServe() }()
		return r, nil
	}
	return nil, errors.New("no port on 127.0.0.1 for a DNS relay")
}

func (r *dohRelay) stop() {
	_ = r.udp.Shutdown()
	_ = r.tcp.Shutdown()
}

// zoneOf asks for the zone of fqdn through the given resolvers (the system's when none), with a client of its
// own so that nothing is remembered from one answer to the next. A public suffix is not a zone anyone owns.
func zoneOf(ctx context.Context, resolvers []string, fqdn string) (string, error) {
	o := dns01.NewOptions()
	o.RecursiveNameservers = resolvers
	o.Timeout = 4 * time.Second // a resolver that does not answer is found out quickly
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	zone, err := dns01.NewClient(o).FindZoneByFqdn(ctx, fqdn)
	if err != nil {
		return "", err
	}
	if name := strings.TrimSuffix(zone, "."); name != "" {
		if ps, _ := publicSuffix(name); ps == name {
			return zone, fmt.Errorf("DNS answered %s, which is a public suffix, not a zone", name)
		}
	}
	return zone, nil
}

// belowRegistered reports whether a zone is below the registered domain, as lab.example.co.uk is below
// example.co.uk. Such a zone can be one a network keeps to itself, so it is checked against public DNS.
func belowRegistered(zone string) bool {
	name := strings.ToLower(strings.TrimSuffix(zone, "."))
	reg, err := publicsuffix.EffectiveTLDPlusOne(name)
	return err == nil && reg != name
}

var publicSuffix = func(name string) (string, bool) { return publicsuffix.PublicSuffix(name) }

func challengeName(domain string) string {
	return "_acme-challenge." + strings.TrimPrefix(strings.TrimSuffix(domain, "."), "*.") + "."
}

// zoneResolvers decides which DNS servers lego asks during one issuance: the resolvers chosen in Settings, or
// this network's DNS when none are. They are used when they give a proper zone for every name. When they do
// not (a router answering for its local domain, an intercepted query, a resolver that does not answer), a
// relay to DNS-over-HTTPS is started for the issuance, and stop ends it. An error says what each way gave,
// when neither gives a zone.
func zoneResolvers(ctx context.Context, chosen, domains []string, log io.Writer) ([]string, func(), error) {
	nothing := func() {}
	first, where := localDNS, "DNS on this network"
	if len(chosen) > 0 {
		first, where = chosen, "The DNS resolvers set in Settings ("+strings.Join(chosen, ", ")+")"
	}
	var bad []string
	var relay *dohRelay
	for _, d := range domains {
		z, err := zoneOf(ctx, first, challengeName(d))
		if err != nil {
			bad = append(bad, d+" ("+shortDNSErr(err)+")")
			continue
		}
		if !belowRegistered(z) {
			continue
		}
		// a zone below the registered domain may be one the network keeps for itself (an Active Directory
		// domain such as lab.example.co.uk): the public must have it too, or the record goes nowhere the CA looks
		if relay == nil {
			if relay, err = startDoHRelay(ctx); err != nil {
				relay = nil
				continue // nothing to compare with: keep the local answer
			}
		}
		if pz, perr := zoneOf(ctx, []string{relay.addr}, challengeName(d)); perr == nil && !strings.EqualFold(pz, z) {
			bad = append(bad, d+" (DNS answered "+strings.TrimSuffix(z, ".")+", a zone public DNS does not have: public DNS has the name in "+strings.TrimSuffix(pz, ".")+")")
		}
	}
	if len(bad) == 0 {
		if relay != nil {
			relay.stop()
		}
		return chosen, nothing, nil // none chosen: lego uses the system's DNS, as it always has
	}
	if relay == nil {
		var err error
		if relay, err = startDoHRelay(ctx); err != nil {
			return nil, nothing, err
		}
	}
	for _, d := range domains {
		if _, err := zoneOf(ctx, []string{relay.addr}, challengeName(d)); err != nil {
			relay.stop()
			return nil, nothing, fmt.Errorf("DNS gives no zone for %s. %s: %s. Over DNS-over-HTTPS: %s. "+
				"Check that the domain is delegated to the DNS provider's nameservers", d, where, strings.Join(bad, "; "), shortDNSErr(err))
		}
	}
	if log != nil {
		fmt.Fprintf(log, "%s [CERTSMITH] %s did not give the zone for %s: something answers for the domain itself (a router's "+
			"local domain, an internal Active Directory zone, or DNS interception), or does not answer. Asking over DNS-over-HTTPS instead for this issuance.\n",
			time.Now().Format("2006/01/02 15:04:05"), where, strings.Join(bad, ", "))
	}
	return []string{relay.addr}, relay.stop, nil
}

func shortDNSErr(err error) string {
	s := err.Error()
	if i := strings.LastIndex(s, "] "); i >= 0 && strings.HasPrefix(s, "[") {
		s = s[i+2:]
	}
	return s
}

// FindZone is the zone of fqdn as an issuance would find it, for the DNS test: through the resolvers set in
// Settings or this network's DNS, or over DNS-over-HTTPS where those cannot give it. via says which.
func FindZone(ctx context.Context, chosen []string, fqdn string) (zone, via string, err error) {
	first, where := localDNS, "this network's DNS"
	if len(chosen) > 0 {
		first, where = chosen, "the DNS resolvers set in Settings"
	}
	z, lerr := zoneOf(ctx, first, fqdn)
	if lerr == nil && !belowRegistered(z) {
		return z, where, nil
	}
	relay, err := startDoHRelay(ctx)
	if err != nil {
		if lerr == nil {
			return z, where, nil
		}
		return "", "", lerr
	}
	defer relay.stop()
	if lerr == nil {
		pz, perr := zoneOf(ctx, []string{relay.addr}, fqdn)
		if perr != nil || strings.EqualFold(pz, z) {
			return z, where, nil
		}
		return pz, "DNS-over-HTTPS, because " + where + " answers " + strings.TrimSuffix(z, ".") + ", a zone public DNS does not have", nil
	}
	z, err = zoneOf(ctx, []string{relay.addr}, fqdn)
	if err != nil {
		return "", "", fmt.Errorf("through %s: %s; over DNS-over-HTTPS: %s", where, shortDNSErr(lerr), shortDNSErr(err))
	}
	return z, "DNS-over-HTTPS, because " + where + " does not give it (" + shortDNSErr(lerr) + ")", nil
}
