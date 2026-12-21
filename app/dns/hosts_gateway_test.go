package dns

import (
	"context"
	go_errors "errors"
	stdnet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/geodata"
	feature_dns "github.com/xtls/xray-core/app/dns/types"
)

// useGatewayAddrs replaces the device address source with a function that is read on every lookup.
func useGatewayAddrs(t *testing.T, list func() ([]stdnet.IP, error)) {
	t.Helper()
	old := gatewayAddrs
	gatewayAddrs = &gatewayAddrCache{list: list, now: time.Now} // ttl 0: never cached
	t.Cleanup(func() { gatewayAddrs = old })
}

func newGatewayTestDNS(hosts *StaticHosts) *DNS {
	return &DNS{
		hosts:    hosts,
		ipOption: &feature_dns.IPOption{IPv4Enable: true, IPv6Enable: true},
		ctx:      context.Background(),
	}
}

func TestLookupIPGatewayHost(t *testing.T) {
	cur := []stdnet.IP{{192, 168, 43, 1}, stdnet.ParseIP("2001:db8::1")}
	var curErr error
	useGatewayAddrs(t, func() ([]stdnet.IP, error) { return cur, curErr })
	s := newGatewayTestDNS(&StaticHosts{})

	both := feature_dns.IPOption{IPv4Enable: true, IPv6Enable: true}
	only4 := feature_dns.IPOption{IPv4Enable: true}
	only6 := feature_dns.IPOption{IPv6Enable: true}

	check := func(name string, option feature_dns.IPOption, want ...stdnet.IP) {
		t.Helper()
		ips, ttl, err := s.LookupIP(context.Background(), name, option)
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", name, err)
		}
		if ttl == 0 {
			t.Errorf("%s: ttl is 0", name)
		}
		if len(ips) != len(want) {
			t.Fatalf("%s: got %v, want %v", name, ips, want)
		}
		for i := range want {
			if !ips[i].Equal(want[i]) {
				t.Fatalf("%s: got %v, want %v", name, ips, want)
			}
			if v4 := want[i].To4() != nil; v4 != (len(ips[i]) == stdnet.IPv4len) {
				t.Fatalf("%s: %v has the wrong length for its family", name, ips[i])
			}
		}
	}

	check(gatewayHostName, both, stdnet.ParseIP("192.168.43.1"), stdnet.ParseIP("2001:db8::1"))
	check(gatewayHostName, only4, stdnet.ParseIP("192.168.43.1"))
	check(gatewayHostName, only6, stdnet.ParseIP("2001:db8::1"))
	// Case does not matter and a trailing dot (FQDN form) is accepted.
	check("Gateway.MagicV2Ray.HuskyDG.Internal.", only4, stdnet.ParseIP("192.168.43.1"))

	// The device moved to another network: the next lookup sees it, nothing was restarted.
	cur = []stdnet.IP{{10, 1, 2, 3}}
	check(gatewayHostName, both, stdnet.ParseIP("10.1.2.3"))

	// A family the device does not have is an empty answer, not a wrong address.
	if _, _, err := s.LookupIP(context.Background(), gatewayHostName, only6); !go_errors.Is(err, feature_dns.ErrEmptyResponse) {
		t.Fatalf("IPv6 only on an IPv4 device: err = %v, want ErrEmptyResponse", err)
	}
	cur = nil
	if _, _, err := s.LookupIP(context.Background(), gatewayHostName, both); !go_errors.Is(err, feature_dns.ErrEmptyResponse) {
		t.Fatalf("no address at all: err = %v, want ErrEmptyResponse", err)
	}

	curErr = go_errors.New("netlink denied")
	if _, _, err := s.LookupIP(context.Background(), gatewayHostName, both); err == nil {
		t.Fatal("expected the listing error to be returned")
	}
}

func TestLookupIPGatewayHostConfigEntryWins(t *testing.T) {
	useGatewayAddrs(t, func() ([]stdnet.IP, error) { return []stdnet.IP{{192, 168, 43, 1}}, nil })
	hosts, err := NewStaticHosts([]*Config_HostMapping{{
		Domain: &geodata.DomainRule{Value: &geodata.DomainRule_Custom{Custom: &geodata.Domain{Type: geodata.Domain_Full, Value: gatewayHostName}}},
		Ip:     [][]byte{{10, 0, 0, 1}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	s := newGatewayTestDNS(hosts)
	ips, _, err := s.LookupIP(context.Background(), gatewayHostName, feature_dns.IPOption{IPv4Enable: true, IPv6Enable: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 1 || !ips[0].Equal(stdnet.IPv4(10, 0, 0, 1)) {
		t.Fatalf("got %v, want the config entry 10.0.0.1", ips)
	}
}
