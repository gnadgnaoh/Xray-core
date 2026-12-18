package dns

import (
	"fmt"
	stdnet "net"
	"regexp"
	"sort"
	"sync"
	"time"
)

// gatewayHostName is a built-in dns.hosts entry: it always resolves to the
// addresses this device has right now (e.g. 192.168.43.1 on a hotspot), read at
// query time. A `hosts` entry with the same name in the config wins.
//
// It is the dynamic counterpart of the `gateway.local` name the WebUI pins into
// dns.hosts when it writes the config. A pinned list goes stale after a network
// change; this one does not, and it needs no config entry and no restart.
const gatewayHostName = "gateway.magicv2ray.huskydg.internal"

// gatewayCacheTTL only collapses bursts of queries (A + AAAA, several clients);
// a network change is visible on the next query after it expires.
const gatewayCacheTTL = time.Second

// gatewaySkipIface matches the interfaces that never count as "this device" for
// clients: loopback and the proxy's own tun / VPN tun devices. Keep in sync with
// LOCAL_ADDR_SKIP_IFACE_RE (main.js) and NetInfo.skipIface (Java).
var gatewaySkipIface = regexp.MustCompile(`(?i)^(lo|xraytun\d*|tun\d*)$`)

// ifaceAddr is one address configured on one interface.
type ifaceAddr struct {
	Name string
	IP   stdnet.IP
}

// usableGatewayIP drops what a client cannot use to reach this device:
// loopback, wildcard, link-local and multicast (same rules as NetInfo.addLocalAddr).
func usableGatewayIP(ip stdnet.IP) bool {
	return ip != nil && !ip.IsLoopback() && !ip.IsUnspecified() &&
		!ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() && !ip.IsMulticast()
}

// collectGatewayIPs filters and de-duplicates addresses; IPv4 comes first, then IPv6,
// each in the order the interfaces were listed.
func collectGatewayIPs(addrs []ifaceAddr) []stdnet.IP {
	seen := make(map[string]struct{}, len(addrs))
	out := make([]stdnet.IP, 0, len(addrs))
	for _, a := range addrs {
		if gatewaySkipIface.MatchString(a.Name) || !usableGatewayIP(a.IP) {
			continue
		}
		ip := a.IP
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		}
		key := ip.String()
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, ip)
	}
	sort.SliceStable(out, func(i, j int) bool {
		return len(out[i]) == stdnet.IPv4len && len(out[j]) != stdnet.IPv4len
	})
	return out
}

// listIfaceAddrsStd uses the Go resolver of interfaces. Interfaces that are down
// or loopback are left out here already.
func listIfaceAddrsStd() ([]ifaceAddr, error) {
	ifs, err := stdnet.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []ifaceAddr
	for i := range ifs {
		ifi := &ifs[i]
		if ifi.Flags&stdnet.FlagUp == 0 || ifi.Flags&stdnet.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			switch v := a.(type) {
			case *stdnet.IPNet:
				out = append(out, ifaceAddr{ifi.Name, v.IP})
			case *stdnet.IPAddr:
				out = append(out, ifaceAddr{ifi.Name, v.IP})
			}
		}
	}
	return out, nil
}

// listIfaceAddrs reads the device addresses. Android 11+ refuses RTM_GETLINK to
// apps (the non-root VPN app runs Xray as itself), which makes net.Interfaces
// fail; then the platform fallback (RTM_GETADDR + ioctl, see gateway_addrs_linux.go)
// is used.
func listIfaceAddrs() ([]ifaceAddr, error) {
	out, err := listIfaceAddrsStd()
	if err == nil && len(out) > 0 {
		return out, nil
	}
	fb, ferr := listIfaceAddrsFallback()
	if ferr == nil && len(fb) > 0 {
		return fb, nil
	}
	switch {
	case err != nil && ferr != nil:
		return nil, fmt.Errorf("%w (fallback: %v)", err, ferr)
	case err != nil:
		return nil, fmt.Errorf("%w (fallback found no address)", err)
	}
	return out, nil
}

func listGatewayIPs() ([]stdnet.IP, error) {
	addrs, err := listIfaceAddrs()
	if err != nil {
		return nil, err
	}
	return collectGatewayIPs(addrs), nil
}

// gatewayAddrCache memoizes the last listing for gatewayCacheTTL.
type gatewayAddrCache struct {
	list func() ([]stdnet.IP, error)
	now  func() time.Time
	ttl  time.Duration

	mu  sync.Mutex
	ips []stdnet.IP
	at  time.Time
	ok  bool
}

func newGatewayAddrCache() *gatewayAddrCache {
	return &gatewayAddrCache{list: listGatewayIPs, now: time.Now, ttl: gatewayCacheTTL}
}

// get returns a copy of the current addresses. A failed listing is not cached.
func (c *gatewayAddrCache) get() ([]stdnet.IP, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ok && c.now().Sub(c.at) < c.ttl {
		return append([]stdnet.IP(nil), c.ips...), nil
	}
	ips, err := c.list()
	if err != nil {
		c.ok = false
		return nil, err
	}
	c.ips, c.at, c.ok = ips, c.now(), true
	return append([]stdnet.IP(nil), ips...), nil
}
