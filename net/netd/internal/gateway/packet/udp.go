package packet

import (
	"context"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"time"

	upstreamForwarder "github.com/containers/gvisor-tap-vsock/pkg/services/forwarder"
	"github.com/vandycknick/silo/net/netd/internal/gateway/hooks"
	"github.com/vandycknick/silo/net/netd/internal/gateway/router"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const udpConnTrackTimeout = 90 * time.Second

func UDP(ctx context.Context, s *stack.Stack, nat map[tcpip.Address]tcpip.Address, natLock *sync.Mutex, ec2MetadataAccess bool, route *router.Router, flows *FlowTracker, metadata TCPMetadata) *udp.Forwarder {
	return udp.NewForwarder(s, func(r *udp.ForwarderRequest) bool {
		id := r.ID()
		localAddress := id.LocalAddress
		flow := hooks.Flow{
			Protocol:   "udp",
			SourceIP:   addressIP(id.RemoteAddress),
			SourcePort: id.RemotePort,
			DestIP:     addressIP(localAddress),
			DestPort:   id.LocalPort,
			VMID:       metadata.VMID,
			RunID:      metadata.RunID,
			NetworkID:  metadata.NetworkID,
		}
		flow = route.WithFlowID(flow)
		if !flows.Start() {
			route.RecordFlowOutcome(flow, deniedFlow("session_draining"), "session_draining")
			return false
		}
		flowStarted := true
		defer func() {
			if flowStarted {
				flows.Done()
			}
		}()

		if !ec2MetadataAccess && linkLocal().Contains(localAddress) {
			route.RecordFlowOutcome(flow, deniedFlow("metadata_disabled"), "metadata_disabled")
			return true
		}
		if localAddress == header.IPv4Broadcast {
			route.RecordFlowOutcome(flow, deniedFlow("broadcast_unsupported"), "broadcast_unsupported")
			return true
		}

		natLock.Lock()
		if replaced, ok := nat[localAddress]; ok && !route.IsTailnetDestination(flow.DestIP) {
			localAddress = replaced
		}
		natLock.Unlock()
		flow.DestIP = addressIP(localAddress)
		decision, err := route.Decide(ctx, flow)
		if err != nil {
			slog.Warn("udp policy hook failed", "error", err)
			route.RecordFlowOutcome(flow, deniedFlow("policy_error"), "policy_error")
			return false
		}
		if decision.Action == hooks.RouteDeny {
			route.RecordFlow(flow, decision)
			return false
		}
		if decision.Tunnel != nil {
			route.RecordFlowOutcome(flow, decision, "tunnel_error")
			return false
		}

		var wq waiter.Queue
		ep, tcpErr := r.CreateEndpoint(&wq)
		if tcpErr != nil {
			logCreateEndpointError("udp", flow, tcpErr)
			route.RecordFlowOutcome(flow, decision, "endpoint_error")
			return false
		}

		p, err := upstreamForwarder.NewUDPProxy(&autoStoppingUDPListener{underlying: gonet.NewUDPConn(&wq, ep)}, func(net.Addr) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "udp", net.JoinHostPort(localAddress.String(), strconv.Itoa(int(id.LocalPort))))
		})
		if err != nil {
			ep.Close()
			route.RecordFlowOutcome(flow, decision, "upstream_error")
			return false
		}
		flowStarted = false
		go func() {
			defer flows.Done()
			p.Run()
			ep.Close()
			route.RecordFlow(flow, decision)
		}()
		return true
	})
}

type autoStoppingUDPListener struct {
	underlying udpConn
}

type udpConn interface {
	ReadFrom(b []byte) (int, net.Addr, error)
	WriteTo(b []byte, addr net.Addr) (int, error)
	SetReadDeadline(t time.Time) error
	Close() error
}

func (l *autoStoppingUDPListener) ReadFrom(b []byte) (int, net.Addr, error) {
	_ = l.underlying.SetReadDeadline(time.Now().Add(udpConnTrackTimeout))
	return l.underlying.ReadFrom(b)
}

func (l *autoStoppingUDPListener) WriteTo(b []byte, addr net.Addr) (int, error) {
	_ = l.underlying.SetReadDeadline(time.Now().Add(udpConnTrackTimeout))
	return l.underlying.WriteTo(b, addr)
}

func (l *autoStoppingUDPListener) SetReadDeadline(t time.Time) error {
	return l.underlying.SetReadDeadline(t)
}

func (l *autoStoppingUDPListener) Close() error {
	return l.underlying.Close()
}
