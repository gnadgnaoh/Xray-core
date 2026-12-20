package dns

import (
	"strings"

	"github.com/xtls/xray-core/common/net"
	dns_feature "github.com/xtls/xray-core/app/dns/types"
)

var gatewayAddrs = newGatewayAddrCache()

func isGatewayHostName(domain string) bool {
	return strings.EqualFold(domain, gatewayHostName)
}

// lookupGatewayHost answers the built-in gateway host name with the device's
// addresses as of now, limited to the families the query asks for. An empty
// result means the device has no usable address of that family.
func lookupGatewayHost(option dns_feature.IPOption) ([]net.IP, error) {
	raw, err := gatewayAddrs.get()
	if err != nil {
		return nil, err
	}
	ips := make([]net.IP, 0, len(raw))
	for _, r := range raw {
		if addr := net.IPAddress(r); addr != nil {
			ips = append(ips, addr.IP())
		}
	}
	return filterSystemDNSIPs(ips, option), nil
}
