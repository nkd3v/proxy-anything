package main

import (
	"context"
	"errors"
	"net/netip"
	"os"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const nic tcpip.NICID = 1

// Flow identifies a connection as the app on this Mac sees it.
type Flow struct {
	UDP bool
	Src netip.AddrPort
	Dst netip.AddrPort
}

type flowHandler interface {
	// HandleTCP runs in its own goroutine. accept completes the handshake and
	// must be called at most once; without it the app sees "connection refused".
	HandleTCP(f Flow, accept func() (*gonet.TCPConn, error))
	// HandleUDP runs on the packet path. Returning false rejects the datagram
	// with ICMP port unreachable.
	HandleUDP(f Flow, accept func() (*gonet.UDPConn, error)) bool
}

// Netstack terminates every connection arriving on the tunnel in user space.
type Netstack struct {
	stack *stack.Stack
	ep    *channel.Endpoint
	dev   tun.Device
}

func tcpipErr(e tcpip.Error) error {
	if e == nil {
		return nil
	}
	return errors.New(e.String())
}

func flowOf(id stack.TransportEndpointID, udp bool) Flow {
	conv := func(a netip.AddrPort) netip.AddrPort { return netip.AddrPortFrom(a.Addr().Unmap(), a.Port()) }
	return Flow{udp, conv(id.Remote), conv(id.Local)}
}

func newNetstack(dev tun.Device, h flowHandler) (*Netstack, error) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	ep := channel.New(1024, tunMTU, "")
	n := &Netstack{s, ep, dev}

	sack := tcpip.TCPSACKEnabled(true)
	rcv := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4 << 10, Default: 512 << 10, Max: 4 << 20}
	snd := tcpip.TCPSendBufferSizeRangeOption{Min: 4 << 10, Default: 512 << 10, Max: 4 << 20}
	for _, opt := range []tcpip.SettableTransportProtocolOption{&sack, &rcv, &snd} {
		if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, opt); err != nil {
			return nil, tcpipErr(err)
		}
	}
	if err := s.CreateNIC(nic, ep); err != nil {
		return nil, tcpipErr(err)
	}
	// Accept packets for, and answer from, any address.
	if err := s.SetPromiscuousMode(nic, true); err != nil {
		return nil, tcpipErr(err)
	}
	if err := s.SetSpoofing(nic, true); err != nil {
		return nil, tcpipErr(err)
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nic},
		{Destination: header.IPv6EmptySubnet, NIC: nic},
	})

	tf := tcp.NewForwarder(s, 0, 4096, func(r *tcp.ForwarderRequest) {
		accepted := false
		h.HandleTCP(flowOf(r.ID(), false), func() (*gonet.TCPConn, error) {
			accepted = true
			var wq waiter.Queue
			e, err := r.CreateEndpoint(&wq)
			r.Complete(err != nil)
			if err != nil {
				return nil, tcpipErr(err)
			}
			e.SocketOptions().SetKeepAlive(true)
			return gonet.NewTCPConn(&wq, e), nil
		})
		if !accepted {
			r.Complete(true)
		}
	})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tf.HandlePacket)

	uf := udp.NewForwarder(s, func(r *udp.ForwarderRequest) bool {
		return h.HandleUDP(flowOf(r.ID(), true), func() (*gonet.UDPConn, error) {
			var wq waiter.Queue
			e, err := r.CreateEndpoint(&wq)
			if err != nil {
				return nil, tcpipErr(err)
			}
			return gonet.NewUDPConn(&wq, e), nil
		})
	})
	s.SetTransportProtocolHandler(udp.ProtocolNumber, uf.HandlePacket)
	return n, nil
}

const tunHeadroom = 4 // the utun address-family prefix

// Run moves packets until the device fails or closes.
func (n *Netstack) Run() error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		buf := make([]byte, tunHeadroom+tunMTU+256)
		for {
			pkt := n.ep.ReadContext(ctx)
			if pkt == nil {
				return
			}
			size := tunHeadroom
			for _, s := range pkt.AsSlices() {
				size += copy(buf[size:], s)
			}
			pkt.DecRef()
			// A failed write is a lost packet; a dead device ends the read loop.
			_, _ = n.dev.Write([][]byte{buf[:size]}, tunHeadroom)
		}
	}()

	batch := n.dev.BatchSize()
	bufs, sizes := make([][]byte, batch), make([]int, batch)
	for i := range bufs {
		bufs[i] = make([]byte, 65535+tunHeadroom)
	}
	for {
		count, err := n.dev.Read(bufs, sizes, tunHeadroom)
		for i := range count {
			n.inject(bufs[i][tunHeadroom : tunHeadroom+sizes[i]])
		}
		if err != nil && !errors.Is(err, tun.ErrTooManySegments) {
			if errors.Is(err, os.ErrClosed) {
				return nil
			}
			return err
		}
	}
}

func (n *Netstack) inject(p []byte) {
	if len(p) == 0 {
		return
	}
	var proto tcpip.NetworkProtocolNumber
	switch p[0] >> 4 {
	case 4:
		if len(p) < header.IPv4MinimumSize || p[9] == byte(header.ICMPv4ProtocolNumber) {
			return // a proxy cannot ping; do not fake the replies
		}
		proto = header.IPv4ProtocolNumber
	case 6:
		if len(p) < header.IPv6MinimumSize || p[6] == byte(header.ICMPv6ProtocolNumber) {
			return
		}
		proto = header.IPv6ProtocolNumber
	default:
		return
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(p)})
	n.ep.InjectInbound(proto, pkt)
	pkt.DecRef()
}

func (n *Netstack) Close() {
	n.dev.Close()
	n.ep.Close()
	n.stack.Close()
}
