package acme

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-acme/lego/v5/challenge/dnspersist01"
	"github.com/miekg/dns"
)

// a network like the one this was written for: its DNS answers for example.co.uk itself, with no SOA, so
// the search for the zone climbs to co.uk
func splitDNS(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		r := new(dns.Msg)
		r.SetReply(q)
		if q.Question[0].Name == "good.example." && q.Question[0].Qtype == dns.TypeSOA {
			rr, _ := dns.NewRR("good.example. 300 IN SOA ns.good.example. h.good.example. 1 900 300 2419200 10800")
			r.Answer = append(r.Answer, rr)
		}
		// an Active Directory zone the network keeps to itself, and a sub-zone that is delegated in public too
		for _, z := range []string{"lab.example.co.uk.", "pub.example.co.uk."} {
			if q.Question[0].Name == z && q.Question[0].Qtype == dns.TypeSOA {
				rr, _ := dns.NewRR(z + " 300 IN SOA dc03." + z + " hostmaster." + z + " 1 900 300 2419200 10800")
				r.Answer = append(r.Answer, rr)
			}
		}
		if q.Question[0].Name == "co.uk." && q.Question[0].Qtype == dns.TypeSOA {
			rr, _ := dns.NewRR("co.uk. 300 IN SOA dns1.nic.uk. hostmaster.nominet.org.uk. 1 900 300 2419200 10800")
			r.Answer = append(r.Answer, rr)
		}
		if strings.HasPrefix(q.Question[0].Name, "nothere.") {
			r.Rcode = dns.RcodeNameError
		}
		_ = w.WriteMsg(r)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

// DNS-over-HTTPS that knows the real zone
func fakeDoH(t *testing.T, zone string) *int {
	asked := new(int)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*asked++
		body, _ := io.ReadAll(r.Body)
		var q dns.Msg
		if r.Header.Get("Content-Type") != "application/dns-message" || q.Unpack(body) != nil || q.Id != 0 {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		a := new(dns.Msg)
		a.SetReply(&q)
		if q.Question[0].Name == zone && q.Question[0].Qtype == dns.TypeSOA {
			rr, _ := dns.NewRR(zone + " 300 IN SOA ns1.example.net. dns.example.net. 1 10000 2400 604800 1800")
			a.Answer = append(a.Answer, rr)
		}
		wire, _ := a.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(wire)
	}))
	t.Cleanup(srv.Close)
	oldE, oldC, oldL := dohEndpoints, dohClient, localDNS
	dohEndpoints, dohClient = []string{srv.URL + "/dns-query"}, srv.Client()
	t.Cleanup(func() { dohEndpoints, dohClient, localDNS = oldE, oldC, oldL })
	return asked
}

func TestAZoneLocalDNSAnswersForItselfIsFoundOverDoH(t *testing.T) {
	asked := fakeDoH(t, "example.co.uk.")
	localDNS = []string{splitDNS(t)}
	var log bytes.Buffer
	res, stop, err := zoneResolvers(context.Background(), nil, []string{"*.example.co.uk", "example.co.uk"}, &log)
	if err != nil || len(res) != 1 || !strings.HasPrefix(res[0], "127.0.0.1:") {
		t.Fatalf("%v %v", res, err)
	}
	if !strings.Contains(log.String(), "did not give the zone for *.example.co.uk (DNS answered co.uk, which is a public suffix") {
		t.Errorf("log: %s", log.String())
	}
	// lego, pointed at the relay, finds the real zone, for the challenge name and also over TCP
	if z, err := zoneOf(context.Background(), res, "_acme-challenge.example.co.uk."); err != nil || z != "example.co.uk." {
		t.Fatalf("%q %v", z, err)
	}
	c := &dns.Client{Net: "tcp"}
	q := new(dns.Msg)
	q.SetQuestion("example.co.uk.", dns.TypeSOA)
	if r, _, err := c.Exchange(q, res[0]); err != nil || len(r.Answer) != 1 || r.Id != q.Id {
		t.Errorf("over TCP: %v %v", r, err)
	}
	stop()
	if _, _, err := c.Exchange(q, res[0]); err == nil {
		t.Error("the relay is still there after the issuance")
	}
	if *asked == 0 {
		t.Error("DoH was not asked")
	}
}

func TestLocalDNSIsUsedWhenItAnswersProperly(t *testing.T) {
	asked := fakeDoH(t, "example.co.uk.")
	localDNS = []string{splitDNS(t)}
	var log bytes.Buffer
	res, stop, err := zoneResolvers(context.Background(), nil, []string{"*.good.example", "www.good.example"}, &log)
	stop()
	if err != nil || res != nil || *asked != 0 || log.Len() != 0 {
		t.Errorf("a network whose DNS is right must be left alone: %v %v asked %d %q", res, err, *asked, log.String())
	}
}

func TestResolversChosenInSettingsAreUsedWhenTheyGiveTheZone(t *testing.T) {
	asked := fakeDoH(t, "good.example.")
	chosen := []string{splitDNS(t)}
	localDNS = []string{"192.0.2.1:53"} // never asked when resolvers are chosen
	res, stop, err := zoneResolvers(context.Background(), chosen, []string{"*.www.good.example"}, nil)
	defer stop()
	if err != nil || len(res) != 1 || res[0] != chosen[0] || *asked != 0 {
		t.Errorf("resolvers chosen in Settings that give the zone must be used: %v %v asked %d", res, err, *asked)
	}
}

// Public resolvers chosen in Settings, on a network that catches every DNS query, answer as the router does.
func TestResolversChosenInSettingsThatGiveNoZoneFallBackToDoH(t *testing.T) {
	asked := fakeDoH(t, "example.co.uk.")
	var log strings.Builder
	res, stop, err := zoneResolvers(context.Background(), []string{splitDNS(t)}, []string{"*.example.co.uk"}, &log)
	defer stop()
	if err != nil || len(res) != 1 || !strings.HasPrefix(res[0], "127.0.0.1:") || *asked == 0 {
		t.Fatalf("%v %v asked %d", res, err, *asked)
	}
	if !strings.Contains(log.String(), "The DNS resolvers set in Settings") || !strings.Contains(log.String(), "DNS-over-HTTPS") {
		t.Errorf("log: %s", log.String())
	}
	if z, via, err := FindZone(context.Background(), []string{splitDNS(t)}, "_acme-challenge.example.co.uk."); err != nil || z != "example.co.uk." || !strings.Contains(via, "resolvers set in Settings") {
		t.Errorf("%q %q %v", z, via, err)
	}
}

func TestNoZoneAnywhereIsSaidPlainly(t *testing.T) {
	fakeDoH(t, "other.example.")
	localDNS = []string{splitDNS(t)}
	_, _, err := zoneResolvers(context.Background(), nil, []string{"example.co.uk"}, nil)
	if err == nil || !strings.Contains(err.Error(), "DNS gives no zone for example.co.uk. DNS on this network:") || !strings.Contains(err.Error(), "Over DNS-over-HTTPS:") {
		t.Fatalf("err = %v", err)
	}
	if z, via, err := FindZone(context.Background(), nil, "_acme-challenge.example.co.uk."); err == nil {
		t.Errorf("%s %s", z, via)
	}
}

func TestTheDNSTestSaysHowTheZoneWasFound(t *testing.T) {
	fakeDoH(t, "example.co.uk.")
	localDNS = []string{splitDNS(t)}
	z, via, err := FindZone(context.Background(), nil, "_acme-challenge.example.co.uk.")
	if err != nil || z != "example.co.uk." || !strings.Contains(via, "DNS-over-HTTPS") {
		t.Errorf("%q %q %v", z, via, err)
	}
}

// dns-persist-01 looks its standing record up through the same DNS as DNS-01 finds the zone with: on a network
// that answers for the domain itself, a published record would otherwise look missing.
func TestStandingRecordLookupsUseDoHWhereLocalDNSAnswersForTheDomain(t *testing.T) {
	asked := fakeDoH(t, "example.co.uk.")
	localDNS = []string{splitDNS(t)}
	done := usePersistResolvers(context.Background(), Request{Domains: []string{"*.example.co.uk"}}, nil)
	before := *asked
	_, _ = dnspersist01.DefaultClient().LookupTXT(context.Background(), "_validation-persist.example.co.uk.")
	if *asked == before {
		t.Error("the standing record was looked up through local DNS")
	}
	done()
	before = *asked
	_, _ = dnspersist01.DefaultClient().LookupTXT(context.Background(), "_validation-persist.example.co.uk.")
	if *asked != before {
		t.Error("the relay was still used after the issuance")
	}
}

// An internal Active Directory zone (lab.example.co.uk) looks like a proper zone locally, but the DNS provider
// and the CA only know example.co.uk: public DNS decides.
func TestAnInternalSubZoneIsCheckedAgainstPublicDNS(t *testing.T) {
	asked := fakeDoH(t, "example.co.uk.")
	localDNS = []string{splitDNS(t)}
	var log bytes.Buffer
	res, stop, err := zoneResolvers(context.Background(), nil, []string{"*.lab.example.co.uk"}, &log)
	defer stop()
	if err != nil || len(res) != 1 || !strings.HasPrefix(res[0], "127.0.0.1:") || *asked == 0 {
		t.Fatalf("%v %v asked %d", res, err, *asked)
	}
	if !strings.Contains(log.String(), "DNS answered lab.example.co.uk, a zone public DNS does not have: public DNS has the name in example.co.uk") {
		t.Errorf("log: %s", log.String())
	}
	if z, err := zoneOf(context.Background(), res, "_acme-challenge.lab.example.co.uk."); err != nil || z != "example.co.uk." {
		t.Fatalf("%q %v", z, err)
	}
	if z, via, err := FindZone(context.Background(), nil, "_acme-challenge.lab.example.co.uk."); err != nil || z != "example.co.uk." || !strings.Contains(via, "a zone public DNS does not have") {
		t.Errorf("%q %q %v", z, via, err)
	}
}

func TestASubZonePublicDNSAgreesWithStaysLocal(t *testing.T) {
	asked := fakeDoH(t, "pub.example.co.uk.")
	localDNS = []string{splitDNS(t)}
	var log bytes.Buffer
	res, stop, err := zoneResolvers(context.Background(), nil, []string{"*.pub.example.co.uk"}, &log)
	stop()
	if err != nil || res != nil || log.Len() != 0 || *asked == 0 {
		t.Errorf("a delegated sub-zone public DNS agrees with must be left to local DNS: %v %v asked %d %q", res, err, *asked, log.String())
	}
	if z, via, err := FindZone(context.Background(), nil, "_acme-challenge.pub.example.co.uk."); err != nil || z != "pub.example.co.uk." || via != "this network's DNS" {
		t.Errorf("%q %q %v", z, via, err)
	}
}
