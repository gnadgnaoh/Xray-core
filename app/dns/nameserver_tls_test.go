package dns_test

import (
	"context"
	"net/url"
	"testing"
	"time"

	. "github.com/xtls/xray-core/app/dns"
	dns_feature "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
)

func TestTLSLocalNameServer(t *testing.T) {
	url, err := url.Parse("tls+local://1.1.1.1")
	common.Must(err)
	s, err := NewTLSLocalNameServer(url, false, false, 0, net.IP(nil))
	common.Must(err)
	if s.Name() != "DOTL//1.1.1.1:853" {
		t.Fatal("unexpected name: ", s.Name())
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second*5)
	defer cancel()
	ips, _, err := s.QueryIP(ctx, "google.com", dns_feature.IPOption{
		IPv4Enable: true,
		IPv6Enable: true,
	})
	common.Must(err)
	if len(ips) == 0 {
		t.Error("expect some ips, but got 0")
	}
}
