package dns

import (
	"errors"
	stdnet "net"
	"reflect"
	"testing"
	"time"
)

func ipList(ss ...string) []stdnet.IP {
	out := make([]stdnet.IP, 0, len(ss))
	for _, s := range ss {
		out = append(out, stdnet.ParseIP(s))
	}
	return out
}

func TestCollectGatewayIPs(t *testing.T) {
	in := []ifaceAddr{
		{"lo", stdnet.ParseIP("127.0.0.1")},
		{"xraytun0", stdnet.ParseIP("198.18.0.1")},
		{"TUN1", stdnet.ParseIP("10.8.0.2")},
		{"wlan0", stdnet.ParseIP("fe80::1")},             // link-local
		{"wlan0", stdnet.ParseIP("2001:db8::10")},        // kept, listed after IPv4
		{"wlan0", stdnet.ParseIP("192.168.1.20")},        // kept
		{"wlan0", stdnet.ParseIP("::ffff:192.168.1.20")}, // same address, mapped form
		{"ap0", stdnet.ParseIP("192.168.43.1")},          // hotspot
		{"ap0", stdnet.ParseIP("169.254.3.4")},           // link-local
		{"ap0", stdnet.ParseIP("0.0.0.0")},               // wildcard
		{"ap0", stdnet.ParseIP("224.0.0.251")},           // multicast
		{"rmnet_data0", stdnet.ParseIP("10.20.30.40")},
		{"rmnet_data0", nil},
		{"tunnel0", stdnet.ParseIP("10.9.9.9")}, // only tun<digits> is skipped
	}
	got := collectGatewayIPs(in)
	want := ipList("192.168.1.20", "192.168.43.1", "10.20.30.40", "10.9.9.9", "2001:db8::10")
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if !got[i].Equal(want[i]) {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	// IPv4 addresses are returned in 4-byte form so callers can tell the family from len().
	for _, ip := range got[:4] {
		if len(ip) != stdnet.IPv4len {
			t.Errorf("%v is not in 4-byte form", ip)
		}
	}
	if len(got[4]) != stdnet.IPv6len {
		t.Errorf("%v is not in 16-byte form", got[4])
	}
}

func TestCollectGatewayIPsEmpty(t *testing.T) {
	if got := collectGatewayIPs(nil); len(got) != 0 {
		t.Fatalf("got %v", got)
	}
}

func TestGatewayAddrCache(t *testing.T) {
	now := time.Unix(1000, 0)
	calls := 0
	cur := ipList("192.168.1.2")
	var fail error
	c := &gatewayAddrCache{
		ttl: time.Second,
		now: func() time.Time { return now },
		list: func() ([]stdnet.IP, error) {
			calls++
			if fail != nil {
				return nil, fail
			}
			return cur, nil
		},
	}

	first, err := c.get()
	if err != nil || len(first) != 1 || calls != 1 {
		t.Fatalf("first: %v %v calls=%d", first, err, calls)
	}
	// Caller may modify its copy without corrupting the cache.
	first[0] = stdnet.ParseIP("1.1.1.1")

	cur = ipList("10.0.0.5")
	now = now.Add(500 * time.Millisecond)
	again, _ := c.get()
	if calls != 1 || !again[0].Equal(stdnet.ParseIP("192.168.1.2")) {
		t.Fatalf("within ttl the cached list is returned, got %v calls=%d", again, calls)
	}

	now = now.Add(600 * time.Millisecond) // network changed, ttl expired
	fresh, _ := c.get()
	if calls != 2 || !fresh[0].Equal(stdnet.ParseIP("10.0.0.5")) {
		t.Fatalf("after ttl the list is read again, got %v calls=%d", fresh, calls)
	}

	// A failed read is reported and not cached.
	now = now.Add(2 * time.Second)
	fail = errors.New("boom")
	if _, err := c.get(); err == nil {
		t.Fatal("expected error")
	}
	fail = nil
	if ips, err := c.get(); err != nil || len(ips) != 1 || calls != 4 {
		t.Fatalf("recovery: %v %v calls=%d", ips, err, calls)
	}
}

// Both listings read the same machine, so they must agree on what is up and
// on which addresses exist. The fallback is the only path that works for an app
// on Android 11+, so it has to be exercised wherever netlink is allowed.
func TestListIfaceAddrsStdMatchesFallback(t *testing.T) {
	std, err := listIfaceAddrsStd()
	if err != nil {
		t.Skip("net.Interfaces unavailable: ", err)
	}
	fb, err := listIfaceAddrsFallback()
	if err != nil {
		t.Skip("fallback unavailable on this platform: ", err)
	}
	a := collectGatewayIPs(std)
	b := collectGatewayIPs(fb)
	set := func(ips []stdnet.IP) map[string]bool {
		m := map[string]bool{}
		for _, ip := range ips {
			m[ip.String()] = true
		}
		return m
	}
	if !reflect.DeepEqual(set(a), set(b)) {
		t.Fatalf("std=%v fallback=%v", a, b)
	}
}
