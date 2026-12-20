package dns

import (
	"bufio"
	"context"
	"fmt"
	stdnet "net"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	feature_dns "github.com/xtls/xray-core/app/dns/types"
)

func TestParseSystemDNSList(t *testing.T) {
	ips := parseSystemDNSList(" 192.168.1.1, 0.0.0.0, ::1, fe80::1%wlan0, 2001:4860:4860::8888, 192.168.1.1, bad ")
	if len(ips) != 2 {
		t.Fatalf("got %d IPs (%v), want 2", len(ips), ips)
	}
	if ips[0].String() != "192.168.1.1" || ips[1].String() != "2001:4860:4860::8888" {
		t.Fatalf("unexpected IPs: %v", ips)
	}
}

func TestSystemDNSClientProtocol(t *testing.T) {
	a, b := stdnet.Pipe()
	defer a.Close()
	defer b.Close()

	go func() {
		r := bufio.NewReader(b)
		// First request: inject a stale reply (seq 0) before the matching reply (seq 1).
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		if !strings.HasPrefix(line, "get 1") {
			return
		}
		_, _ = fmt.Fprint(b, "0 9.9.9.9\n1 192.168.1.1,8.8.8.8\n")

		// Second request: empty list.
		line, err = r.ReadString('\n')
		if err != nil {
			return
		}
		if !strings.HasPrefix(line, "get 2") {
			return
		}
		_, _ = fmt.Fprint(b, "2 \n")

		// Third request: error response.
		line, err = r.ReadString('\n')
		if err != nil {
			return
		}
		if !strings.HasPrefix(line, "get 3") {
			return
		}
		_, _ = fmt.Fprint(b, "3 err unavailable\n")
	}()

	c := newSystemDNSClient(a)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	ips, err := c.fetch(ctx)
	if err != nil {
		t.Fatalf("fetch 1 failed: %v", err)
	}
	if len(ips) != 2 || ips[0].String() != "192.168.1.1" || ips[1].String() != "8.8.8.8" {
		t.Fatalf("fetch 1 got %v", ips)
	}

	ips, err = c.fetch(ctx)
	if err != nil {
		t.Fatalf("fetch 2 failed: %v", err)
	}
	if len(ips) != 0 {
		t.Fatalf("fetch 2 got %v, want empty", ips)
	}

	if _, err := c.fetch(ctx); err == nil {
		t.Fatal("fetch 3 succeeded, want error")
	}
}

func TestFilterSystemDNSIPs(t *testing.T) {
	ips := parseSystemDNSList("1.1.1.1, 2001:4860:4860::8888")
	v4 := filterSystemDNSIPs(ips, feature_dns.IPOption{IPv4Enable: true})
	if len(v4) != 1 || v4[0].String() != "1.1.1.1" {
		t.Fatalf("v4 filter got %v", v4)
	}
	v6 := filterSystemDNSIPs(ips, feature_dns.IPOption{IPv6Enable: true})
	if len(v6) != 1 || v6[0].String() != "2001:4860:4860::8888" {
		t.Fatalf("v6 filter got %v", v6)
	}
	_ = net.IPv4len
}

