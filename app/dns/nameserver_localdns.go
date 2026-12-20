package dns

import (
	"bufio"
	"context"
	go_errors "errors"
	"fmt"
	"io"
	stdnet "net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	dns_feature "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/routing"
	"golang.org/x/sync/singleflight"
)

const (
	systemDNSFDEnv          = "MV_DNS_SYSTEM_FD"
	maxSystemDNSServers     = 4
	systemDNSFetchTimeout   = 3 * time.Second
	systemDNSIdleResetAfter = 2 * time.Second
)

type deadlineConn interface {
	io.ReadWriteCloser
	SetDeadline(time.Time) error
}

// systemDNSClient queries the Android host (root daemon or non-root VPN app)
// over the inherited MV_DNS_SYSTEM_FD stream socket for the active system DNS
// server IPs.
type systemDNSClient struct {
	mu     sync.Mutex
	conn   deadlineConn
	reader *bufio.Reader
	seq    uint64
	group  singleflight.Group
}

var (
	sysDNSOnce   sync.Once
	sysDNSClient *systemDNSClient
)

func getSystemDNSClient() *systemDNSClient {
	sysDNSOnce.Do(func() {
		sysDNSClient = initSystemDNSClient()
	})
	return sysDNSClient
}

func hasSystemDNSFD() bool {
	if getSystemDNSClient() != nil {
		return true
	}
	raw := strings.TrimSpace(os.Getenv(systemDNSFDEnv))
	if raw == "" {
		return false
	}
	fd, err := strconv.Atoi(raw)
	return err == nil && fd >= 3
}

func initSystemDNSClient() *systemDNSClient {
	raw := strings.TrimSpace(os.Getenv(systemDNSFDEnv))
	if raw == "" {
		return nil
	}
	fd, err := strconv.Atoi(raw)
	if err != nil || fd < 3 {
		return nil
	}
	f := os.NewFile(uintptr(fd), "mv-dns-system")
	if f == nil {
		return nil
	}
	if conn, err := stdnet.FileConn(f); err == nil {
		_ = f.Close()
		return newSystemDNSClient(conn)
	}
	return newSystemDNSClient(f)
}

func newSystemDNSClient(conn deadlineConn) *systemDNSClient {
	return &systemDNSClient{
		conn:   conn,
		reader: bufio.NewReader(conn),
	}
}

func parseSystemDNSList(raw string) []net.IP {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	ips := make([]net.IP, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, p := range parts {
		s := strings.TrimSpace(p)
		if s == "" {
			continue
		}
		if i := strings.IndexByte(s, '%'); i >= 0 {
			s = s[:i]
		}
		parsed := stdnet.ParseIP(s)
		if parsed == nil || parsed.IsUnspecified() || parsed.IsLoopback() {
			continue
		}
		if parsed.To4() == nil && parsed.IsLinkLocalUnicast() {
			continue
		}
		addr := net.IPAddress(parsed)
		if addr == nil {
			continue
		}
		ip := addr.IP()
		key := ip.String()
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		ips = append(ips, ip)
	}
	return ips
}

func (c *systemDNSClient) fetch(ctx context.Context) ([]net.IP, error) {
	if c == nil || c.conn == nil {
		return nil, errors.New("system DNS fd is not available")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ch := c.group.DoChan("sysdns", func() (any, error) {
		return c.doFetch(ctx)
	})
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		ips, _ := res.Val.([]net.IP)
		return ips, nil
	}
}

func (c *systemDNSClient) doFetch(ctx context.Context) ([]net.IP, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.seq++
	seq := c.seq

	dl := time.Now().Add(systemDNSFetchTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(dl) {
		dl = d
	}
	_ = c.conn.SetDeadline(dl)
	defer func() { _ = c.conn.SetDeadline(time.Time{}) }()

	if _, err := fmt.Fprintf(c.conn, "get %d\n", seq); err != nil {
		return nil, errors.New("failed to send system DNS request").Base(err)
	}

	for {
		line, err := c.reader.ReadString('\n')
		if err != nil {
			return nil, errors.New("failed to read system DNS reply").Base(err)
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		seqStr, rest, _ := strings.Cut(line, " ")
		replySeq, err := strconv.ParseUint(seqStr, 10, 64)
		if err != nil {
			return nil, errors.New("invalid system DNS reply sequence: ", line)
		}
		if replySeq < seq {
			// Discard stale reply from an earlier timed-out request.
			continue
		}
		if replySeq != seq {
			return nil, errors.New("unexpected system DNS reply sequence: ", line)
		}
		rest = strings.TrimSpace(rest)
		if strings.HasPrefix(rest, "err") {
			return nil, errors.New("system DNS lookup failed: ", strings.TrimSpace(strings.TrimPrefix(rest, "err")))
		}
		return parseSystemDNSList(rest), nil
	}
}

func fetchSystemDNSIPs(ctx context.Context) ([]net.IP, error) {
	return getSystemDNSClient().fetch(ctx)
}

func filterSystemDNSIPs(ips []net.IP, option dns_feature.IPOption) []net.IP {
	out := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		if (len(ip) == net.IPv4len && option.IPv4Enable) || (len(ip) == net.IPv6len && option.IPv6Enable) {
			out = append(out, ip)
		}
	}
	return out
}

func isLocalDNSName(name string) bool {
	return strings.EqualFold(name, "localdns") || strings.EqualFold(name, "dns-gateway.local")
}

// SystemDNSNameServer resolves domains via UDP port 53 against the active
// system DNS server IPs fetched dynamically from MV_DNS_SYSTEM_FD.
type SystemDNSNameServer struct {
	port            net.Port
	dispatcher      routing.Dispatcher
	disableCache    bool
	serveStale      bool
	serveExpiredTTL uint32
	clientIP        net.IP
	fetchIPs        func(context.Context) ([]net.IP, error)

	mu          sync.Mutex
	servers     map[string]*ClassicNameServer
	lastIPsKey  string
	lastSuccess time.Time
}

// NewSystemDNSNameServer creates a dynamic UDP DNS name server backed by MV_DNS_SYSTEM_FD.
func NewSystemDNSNameServer(port net.Port, dispatcher routing.Dispatcher, disableCache bool, serveStale bool, serveExpiredTTL uint32, clientIP net.IP) *SystemDNSNameServer {
	if port == 0 {
		port = net.Port(53)
	}
	errors.LogInfo(context.Background(), "DNS: created localdns client using ", systemDNSFDEnv, " (port ", port, ")")
	return &SystemDNSNameServer{
		port:            port,
		dispatcher:      dispatcher,
		disableCache:    disableCache,
		serveStale:      serveStale,
		serveExpiredTTL: serveExpiredTTL,
		clientIP:        clientIP,
		fetchIPs:        fetchSystemDNSIPs,
		servers:         make(map[string]*ClassicNameServer),
	}
}

// Name implements Server.
func (s *SystemDNSNameServer) Name() string {
	if s.port != 53 && s.port != 0 {
		return "localdns:" + s.port.String()
	}
	return "localdns"
}

// IsDisableCache implements Server.
func (s *SystemDNSNameServer) IsDisableCache() bool {
	return s.disableCache
}

func (s *SystemDNSNameServer) getServers(ips []net.IP) []*ClassicNameServer {
	if len(ips) > maxSystemDNSServers {
		ips = ips[:maxSystemDNSServers]
	}
	var kb strings.Builder
	for i, ip := range ips {
		if i > 0 {
			kb.WriteByte(',')
		}
		kb.WriteString(ip.String())
	}
	ipsKey := kb.String()

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.lastIPsKey != "" && s.lastIPsKey != ipsKey {
		for _, old := range s.servers {
			old.udpServer.RemoveRay()
			_ = old.requestsCleanup.Close()
		}
		s.servers = make(map[string]*ClassicNameServer, len(ips))
		s.lastSuccess = time.Time{}
	}
	s.lastIPsKey = ipsKey

	stale := !s.lastSuccess.IsZero() && time.Since(s.lastSuccess) > systemDNSIdleResetAfter
	out := make([]*ClassicNameServer, 0, len(ips))
	for _, ip := range ips {
		key := ip.String()
		srv, ok := s.servers[key]
		if !ok {
			dest := net.UDPDestination(net.IPAddress(ip), s.port)
			srv = NewClassicNameServer(dest, s.dispatcher, s.disableCache, s.serveStale, s.serveExpiredTTL, s.clientIP)
			s.servers[key] = srv
		} else if stale {
			// A network switch may reuse the same DNS IP (e.g. 192.168.1.1); drop idle UDP rays.
			srv.udpServer.Reset()
		}
		out = append(out, srv)
	}
	return out
}

func (s *SystemDNSNameServer) markSuccess() {
	s.mu.Lock()
	s.lastSuccess = time.Now()
	s.mu.Unlock()
}

type sysDNSQueryRes struct {
	srv *ClassicNameServer
	ips []net.IP
	ttl uint32
	err error
}

// QueryIP implements Server.
func (s *SystemDNSNameServer) QueryIP(ctx context.Context, domain string, option dns_feature.IPOption) ([]net.IP, uint32, error) {
	serverIPs, err := s.fetchIPs(ctx)
	if err != nil {
		errors.LogInfoInner(ctx, err, s.Name(), " failed to fetch system DNS servers")
		return nil, 0, err
	}
	if len(serverIPs) == 0 {
		errors.LogInfo(ctx, s.Name(), " received empty system DNS server list")
		return nil, 0, dns_feature.ErrEmptyResponse
	}

	srvs := s.getServers(serverIPs)
	if len(srvs) == 1 {
		ips, ttl, err := srvs[0].QueryIP(ctx, domain, option)
		if err != nil {
			srvs[0].udpServer.Reset()
			return nil, 0, err
		}
		s.markSuccess()
		return ips, ttl, nil
	}

	qctx, cancel := context.WithCancel(ctx)
	defer cancel()

	ch := make(chan sysDNSQueryRes, len(srvs))
	for _, srv := range srvs {
		go func(srv *ClassicNameServer) {
			ips, ttl, err := srv.QueryIP(qctx, domain, option)
			ch <- sysDNSQueryRes{srv: srv, ips: ips, ttl: ttl, err: err}
		}(srv)
	}

	var errs []error
	var rcodeErr error
	for range srvs {
		res := <-ch
		if res.err == nil && len(res.ips) > 0 {
			cancel()
			s.markSuccess()
			return res.ips, res.ttl, nil
		}
		e := res.err
		if e == nil {
			e = dns_feature.ErrEmptyResponse
		}
		if !go_errors.Is(e, context.Canceled) {
			res.srv.udpServer.Reset()
		}
		var rc dns_feature.RCodeError
		if go_errors.As(e, &rc) || go_errors.Is(e, dns_feature.ErrEmptyResponse) {
			if rcodeErr == nil {
				rcodeErr = e
			}
		} else {
			errs = append(errs, e)
		}
	}
	if rcodeErr != nil {
		return nil, 0, rcodeErr
	}
	return nil, 0, mergeQueryErrors(domain, errs)
}

