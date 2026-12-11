package web

import (
	"strings"
	"testing"
)

func TestResolverEntries(t *testing.T) {
	for in, want := range map[string]string{
		"1.1.1.1": "1.1.1.1:53", "1.1.1.1:5353": "1.1.1.1:5353", "[2606:4700::1111]:53": "[2606:4700::1111]:53",
		"dns.example.net": "dns.example.net:53", " ": "",
	} {
		if got, err := normResolver(in); err != nil || got != want {
			t.Errorf("%q: %q %v, want %q", in, got, err, want)
		}
	}
	// DNS-over-TLS is not what these resolvers are asked: entering it silently broke issuance
	if _, err := normResolver("1.1.1.1:853"); err == nil || !strings.Contains(err.Error(), "DNS-over-TLS") {
		t.Errorf("port 853 must be refused with a reason: %v", err)
	}
	for _, bad := range []string{"1.1.1.1:0", "1.1.1.1:dns", "not a host"} {
		if _, err := normResolver(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
