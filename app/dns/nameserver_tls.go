package dns

import (
	"context"
	gotls "crypto/tls"
	"net/url"

	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/transport/internet"
)

// DNS over TLS (RFC 7858) uses the same message framing as DNS over TCP,
// so both modes are a TCPNameServer whose connections are wrapped in TLS.

const defaultDoTPort = net.Port(853)

// NewTLSNameServer creates DNS over TLS server object for remote resolving.
func NewTLSNameServer(
	url *url.URL,
	dispatcher routing.Dispatcher,
	disableCache bool, serveStale bool, serveExpiredTTL uint32,
	clientIP net.IP,
) (*TCPNameServer, error) {
	s, err := baseTCPNameServer(url, "DOT", defaultDoTPort, disableCache, serveStale, serveExpiredTTL, clientIP)
	if err != nil {
		return nil, err
	}

	s.dial = func(ctx context.Context) (net.Conn, error) {
		link, err := dispatcher.Dispatch(toDnsContext(ctx, url.String()), *s.destination)
		if err != nil {
			return nil, err
		}

		return dotHandshake(ctx, cnc.NewConnection(
			cnc.ConnectionInputMulti(link.Writer),
			cnc.ConnectionOutputMulti(link.Reader),
		), url.Hostname())
	}

	errors.LogInfo(context.Background(), "DNS: created DOT client initialized for ", url.String())
	return s, nil
}

// NewTLSLocalNameServer creates DNS over TLS client object for local resolving.
func NewTLSLocalNameServer(url *url.URL, disableCache bool, serveStale bool, serveExpiredTTL uint32, clientIP net.IP) (*TCPNameServer, error) {
	s, err := baseTCPNameServer(url, "DOTL", defaultDoTPort, disableCache, serveStale, serveExpiredTTL, clientIP)
	if err != nil {
		return nil, err
	}

	s.dial = func(ctx context.Context) (net.Conn, error) {
		conn, err := internet.DialSystem(ctx, *s.destination, nil)
		if err != nil {
			return nil, err
		}

		return dotHandshake(ctx, conn, url.Hostname())
	}

	errors.LogInfo(context.Background(), "DNS: created Local DOT client initialized for ", url.String())
	return s, nil
}

// dotHandshake verifies the server certificate against serverName, which may
// be a domain or an IP address. It closes conn on failure, and also when ctx
// ends, so that a silent server cannot block reads forever.
func dotHandshake(ctx context.Context, conn net.Conn, serverName string) (net.Conn, error) {
	tlsConn := gotls.Client(conn, &gotls.Config{
		ServerName: serverName,
		MinVersion: gotls.VersionTLS12,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, errors.New("DOT handshake failed with ", serverName).Base(err)
	}
	context.AfterFunc(ctx, func() { conn.Close() })
	return tlsConn, nil
}
