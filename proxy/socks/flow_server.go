package socks

import (
	"context"
	"net/netip"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	udp_proto "github.com/xtls/xray-core/common/protocol/udp"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/udp"
)

const flowMaxUDPRays = 1024

func (s *Server) flowToken() string {
	if s.config.AuthType != AuthType_PASSWORD {
		return ""
	}
	return s.config.Accounts[flowUsername]
}

func flowDestination(network net.Network, a netip.AddrPort) net.Destination {
	return net.Destination{
		Network: network,
		Address: net.IPAddress(a.Addr().AsSlice()),
		Port:    net.Port(a.Port()),
	}
}

func (s *Server) processFlowTCP(ctx context.Context, conn stat.Connection, dispatcher routing.Dispatcher) error {
	if err := conn.SetReadDeadline(time.Now().Add(s.policy().Timeouts.Handshake)); err != nil {
		errors.LogInfoInner(ctx, err, "failed to set deadline")
	}
	h, err := readFlow(conn, s.flowToken())
	if err != nil {
		return errors.New("failed to read flow metadata").Base(err)
	}
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		errors.LogInfoInner(ctx, err, "failed to clear deadline")
	}

	inbound := session.InboundFromContext(ctx)
	inbound.Source = flowDestination(net.Network_TCP, h.source)
	inbound.OwnerUID, inbound.HasOwnerUID = h.uid, true
	if inbound.CanSpliceCopy == 2 {
		inbound.CanSpliceCopy = 1
	}
	dest := flowDestination(net.Network_TCP, h.destination)
	ctx = log.ContextWithAccessMessage(ctx, &log.AccessMessage{
		From:   inbound.Source,
		To:     dest,
		Status: log.AccessAccepted,
		Reason: "",
	})
	if err := dispatcher.DispatchLink(ctx, dest, &transport.Link{
		Reader: buf.NewReader(conn),
		Writer: buf.NewWriter(conn),
	}); err != nil {
		return errors.New("failed to dispatch request").Base(err)
	}
	return nil
}

// One bridge socket may carry several clients (its DNS channels), so each client and owner gets a
// ray of its own, with its own inbound metadata.
type flowRayKey struct {
	source, destination netip.AddrPort // destination only when not full-cone
	uid                 uint32
}

type flowRay struct {
	ctx    context.Context
	server *udp.Dispatcher
	dest   net.Destination
}

func (s *Server) processFlowUDP(ctx context.Context, conn stat.Connection, dispatcher routing.Dispatcher) error {
	token := s.flowToken()
	rays := make(map[flowRayKey]*flowRay)
	dropRays := func() {
		for key, ray := range rays {
			ray.server.RemoveRay()
			delete(rays, key)
		}
	}
	defer dropRays()

	reader := buf.NewPacketReader(conn)
	for {
		mb, err := reader.ReadMultiBuffer()
		if err != nil {
			return err
		}
		for _, payload := range mb {
			h, n, err := parseFlow(payload.Bytes(), true, token)
			if err != nil {
				errors.LogInfoInner(ctx, err, "dropping UDP datagram")
				payload.Release()
				continue
			}
			payload.Advance(int32(n))
			if payload.IsEmpty() {
				payload.Release()
				continue
			}
			dest := flowDestination(net.Network_UDP, h.destination)
			key := flowRayKey{source: h.source, uid: h.uid}
			if !s.cone {
				key.destination = h.destination
			}
			ray := rays[key]
			if ray == nil {
				if len(rays) >= flowMaxUDPRays {
					dropRays()
				}
				inbound := *session.InboundFromContext(ctx)
				inbound.Source = flowDestination(net.Network_UDP, h.source)
				inbound.OwnerUID, inbound.HasOwnerUID = h.uid, true
				client, first := h.source, h.destination
				// Routing writes into the outbound and content of its context: rays must not share them.
				rayCtx := session.ContextWithInbound(ctx, &inbound)
				rayCtx = session.ContextWithOutbounds(rayCtx, []*session.Outbound{{}})
				content := new(session.Content)
				if parent := session.ContentFromContext(ctx); parent != nil {
					content.SniffingRequest = parent.SniffingRequest
				}
				ray = &flowRay{ctx: session.ContextWithContent(rayCtx, content), dest: dest}
				ray.server = udp.NewDispatcher(dispatcher, func(ctx context.Context, packet *udp_proto.Packet) {
					defer packet.Payload.Release()
					peer := first
					if u := packet.Payload.UDP; u != nil && u.Address.Family().IsIP() {
						if ip, ok := netip.AddrFromSlice(u.Address.IP()); ok {
							peer = netip.AddrPortFrom(ip, uint16(u.Port))
						}
					}
					if _, err := conn.Write(encodeFlowReply(peer, client, packet.Payload.Bytes(), token)); err != nil {
						errors.LogInfoInner(ctx, err, "failed to write UDP response")
					}
				})
				rays[key] = ray
			}
			payload.UDP = &dest
			packetCtx := log.ContextWithAccessMessage(ray.ctx, &log.AccessMessage{
				From:   flowDestination(net.Network_UDP, h.source),
				To:     dest,
				Status: log.AccessAccepted,
				Reason: "",
			})
			ray.server.Dispatch(packetCtx, ray.dest, payload)
		}
	}
}
