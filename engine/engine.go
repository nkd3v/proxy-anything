package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

type Route string

const (
	RouteProxy  Route = "proxy"
	RouteDirect Route = "direct"
	RouteBlock  Route = "blocked"
)

// upstreamState is what we know about the current proxy. It is immutable.
type upstreamState struct {
	Upstream
	addrs     []netip.Addr // where the proxy itself lives, if not on loopback
	reachable bool
	udp       bool
	ipv6      bool
}

// Engine decides where each connection goes and carries it there.
type Engine struct {
	owner     *Owner
	resolver  *Resolver
	events    *Events
	readState func() SystemState

	sys       atomic.Pointer[SystemState]
	up        atomic.Pointer[upstreamState] // nil when no system proxy is set
	udpDirect atomic.Bool

	sent, received atomic.Int64
	active         atomic.Int64
	lookups        atomic.Int64
	probed         time.Time
}

func newEngine(events *Events, readState func() SystemState) *Engine {
	e := &Engine{owner: newOwner(), events: events, readState: readState}
	e.resolver = newResolver(func(ctx context.Context, _, addr string) (net.Conn, error) {
		up := e.up.Load()
		if up == nil {
			return nil, errProxyUnreachable
		}
		return up.DialTCP(ctx, e.dialPhysical, addr)
	})
	e.sys.Store(&SystemState{})
	return e
}

// dialPhysical connects without passing through the tunnel.
func (e *Engine) dialPhysical(ctx context.Context, network, addr string) (net.Conn, error) {
	d := net.Dialer{Timeout: 20 * time.Second}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		if strings.EqualFold(host, "localhost") {
			return d.DialContext(ctx, network, addr)
		}
		// A proxy configured by name.
		up := e.up.Load()
		if up == nil || up.Host != host || len(up.addrs) == 0 {
			return nil, errors.New("cannot resolve " + host)
		}
		_, port, _ := net.SplitHostPort(addr)
		ip, addr = up.addrs[0], net.JoinHostPort(up.addrs[0].String(), port)
	}
	if ip.IsLoopback() {
		return d.DialContext(ctx, network, addr)
	}
	sys := e.sys.Load()
	ifname := sys.IF4
	if ip.Is6() && !ip.Is4In6() {
		ifname = sys.IF6
	}
	if ifname != "" {
		d.Control = bindTo(ifname, ip.Is6() && !ip.Is4In6())
	} else if !allowUnbound {
		return nil, errors.New("no network connection")
	}
	return d.DialContext(ctx, network, addr)
}

var allowUnbound bool // lets tests dial without a physical interface

// Refresh follows changes to the system proxy, the network and the proxy's health.
func (e *Engine) Refresh(ctx context.Context) {
	sys := e.readState()
	old := e.up.Load()
	e.sys.Store(&sys)

	want := sys.Proxy.Upstream
	if want == nil {
		if old != nil {
			e.up.Store(nil)
			e.resolver.Reset()
		}
		return
	}
	next := upstreamState{Upstream: *want}
	changed := old == nil || old.Upstream != *want
	if changed {
		e.resolver.Reset()
	} else {
		next = *old
	}
	if !want.Loopback() {
		e.owner.Clear()
		if a, err := netip.ParseAddr(want.Host); err == nil {
			next.addrs = []netip.Addr{a.Unmap()}
		} else if len(next.addrs) == 0 {
			next.addrs = e.lookupDirect(ctx, want.Host)
		}
	}
	if changed {
		// Publish before probing: dialPhysical needs addrs, and traffic need not wait.
		if want.Loopback() {
			e.owner.Locate(want.Port)
		}
		s := next
		e.up.Store(&s)
	}

	wasReachable := next.reachable
	next.reachable = e.proxyAnswers(ctx, *want)
	if next.reachable && (!wasReachable || time.Since(e.probed) > time.Minute) {
		if !wasReachable && want.Loopback() {
			e.owner.Locate(want.Port) // it may have restarted
		}
		s := next
		e.up.Store(&s)
		next.udp, next.ipv6 = e.probe(ctx, next.Upstream)
		e.probed = time.Now()
	}
	e.up.Store(&next)
}

func (e *Engine) proxyAnswers(ctx context.Context, u Upstream) bool {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	conn, err := e.dialPhysical(ctx, "tcp", u.Addr())
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// probe learns what the proxy can carry.
func (e *Engine) probe(ctx context.Context, u Upstream) (udp, ipv6 bool) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	if u.Kind == ProxySOCKS {
		wg.Go(func() {
			if c, err := u.DialUDP(ctx, e.dialPhysical, netip.MustParseAddrPort("1.1.1.1:53")); err == nil {
				udp = true
				c.Close()
			}
		})
	}
	wg.Go(func() {
		for _, t := range []string{"[2606:4700:4700::1111]:443", "[2001:4860:4860::8888]:443"} {
			if c, err := u.DialTCP(ctx, e.dialPhysical, t); err == nil {
				ipv6 = true
				c.Close()
				return
			}
		}
	})
	wg.Wait()
	return
}

func (e *Engine) lookupDirect(ctx context.Context, host string) []netip.Addr {
	name, err := dnsmessage.NewName(strings.TrimSuffix(host, ".") + ".")
	if err != nil {
		return nil
	}
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: uint16(time.Now().UnixNano()), RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	query, err := q.Pack()
	if err != nil {
		return nil
	}
	answer, err := directQuery(ctx, e.dialPhysical, e.sys.Load().DNS, query)
	if err != nil {
		return nil
	}
	var m dnsmessage.Message
	if m.Unpack(answer) != nil {
		return nil
	}
	var out []netip.Addr
	for _, rr := range m.Answers {
		if a, ok := rr.Body.(*dnsmessage.AResource); ok {
			out = append(out, netip.AddrFrom4(a.A))
		}
	}
	return out
}

func (e *Engine) decide(f Flow) (Route, string) {
	if e.owner.Owns(f.UDP, f.Src.Port()) {
		return RouteDirect, "the proxy's own connection"
	}
	up := e.up.Load()
	if up != nil {
		for _, a := range up.addrs {
			if a == f.Dst.Addr() && f.Dst.Port() == up.Port {
				return RouteDirect, "the proxy server"
			}
		}
	}
	if a := f.Dst.Addr(); a.IsMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return RouteBlock, "multicast"
	}
	bypass := e.sys.Load().Proxy.Bypass
	if bypass.MatchAddr(f.Dst.Addr()) || bypass.MatchName(e.resolver.NameOf(f.Dst.Addr())) {
		return RouteDirect, "bypass list"
	}
	if up == nil {
		return RouteBlock, "no system proxy"
	}
	if !f.UDP {
		return RouteProxy, ""
	}
	if up.udp {
		return RouteProxy, ""
	}
	if e.udpDirect.Load() {
		return RouteDirect, "UDP allowed outside the proxy"
	}
	return RouteBlock, "the proxy cannot carry UDP"
}

func (e *Engine) HandleTCP(f Flow, accept func() (*gonet.TCPConn, error)) {
	route, why := e.decide(f)
	if f.Dst.Port() == 53 && route != RouteDirect {
		if conn, err := accept(); err == nil {
			serveDNSStream(conn, e.resolve)
		}
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var out net.Conn
	var err error
	switch route {
	case RouteProxy:
		out, err = e.up.Load().proxyDial(ctx, e, f)
	case RouteDirect:
		out, err = e.dialPhysical(ctx, "tcp", f.Dst.String())
	default:
		err = errors.New(why)
	}
	// Dialing before accepting lets the app see a real failure, and fall back
	// from IPv6 to IPv4 as it would on a normal network.
	if err != nil {
		e.events.Flow(e, f, route, why, err)
		return
	}
	defer out.Close()
	in, err := accept()
	if err != nil {
		return
	}
	defer in.Close()
	e.events.Flow(e, f, route, why, nil)
	e.active.Add(1)
	defer e.active.Add(-1)
	e.relayTCP(in, out)
}

func (up *upstreamState) proxyDial(ctx context.Context, e *Engine, f Flow) (net.Conn, error) {
	if up == nil {
		return nil, errProxyUnreachable
	}
	return up.DialTCP(ctx, e.dialPhysical, f.Dst.String())
}

type countingWriter struct {
	io.Writer
	n *atomic.Int64
}

func (w countingWriter) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	w.n.Add(int64(n))
	return n, err
}

func (e *Engine) relayTCP(in, out net.Conn) {
	var wg sync.WaitGroup
	pipe := func(dst, src net.Conn, n *atomic.Int64) {
		_, err := io.CopyBuffer(countingWriter{dst, n}, struct{ io.Reader }{src}, make([]byte, 64<<10))
		if err != nil {
			in.Close()
			out.Close()
			return
		}
		_ = closeWrite(dst) // pass the half-close on
	}
	wg.Go(func() { pipe(out, in, &e.sent) })
	wg.Go(func() { pipe(in, out, &e.received) })
	wg.Wait()
}

func (e *Engine) HandleUDP(f Flow, accept func() (*gonet.UDPConn, error)) bool {
	route, why := e.decide(f)
	if f.Dst.Port() == 53 && route != RouteDirect {
		conn, err := accept()
		if err == nil {
			go e.serveDNSPackets(conn)
		}
		return true
	}
	if route == RouteBlock {
		if why != "multicast" {
			e.events.Flow(e, f, route, why, nil)
		}
		return false
	}
	in, err := accept()
	if err != nil {
		return true
	}
	go func() {
		defer in.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		var out net.Conn
		var err error
		if up := e.up.Load(); route == RouteDirect {
			out, err = e.dialPhysical(ctx, "udp", f.Dst.String())
		} else if up == nil {
			err = errProxyUnreachable
		} else {
			out, err = up.DialUDP(ctx, e.dialPhysical, f.Dst)
		}
		e.events.Flow(e, f, route, why, err)
		if err != nil {
			return
		}
		defer out.Close()
		e.active.Add(1)
		defer e.active.Add(-1)
		e.relayUDP(in, out)
	}()
	return true
}

const udpIdle = 2 * time.Minute

func (e *Engine) relayUDP(in, out net.Conn) {
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	pipe := func(dst, src net.Conn, n *atomic.Int64) {
		defer in.Close()
		defer out.Close()
		buf := make([]byte, 65535)
		for {
			src.SetReadDeadline(time.Now().Add(udpIdle))
			size, err := src.Read(buf)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() && time.Since(time.Unix(0, last.Load())) < udpIdle {
					continue // the other direction is still busy
				}
				return
			}
			last.Store(time.Now().UnixNano())
			if _, err := dst.Write(buf[:size]); err == nil {
				n.Add(int64(size))
			} else if errors.Is(err, net.ErrClosed) {
				return
			}
		}
	}
	var wg sync.WaitGroup
	wg.Go(func() { pipe(out, in, &e.sent) })
	wg.Go(func() { pipe(in, out, &e.received) })
	wg.Wait()
}

func (e *Engine) serveDNSPackets(conn net.Conn) {
	defer conn.Close()
	buf := make([]byte, 4096)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		conn.SetReadDeadline(time.Now().Add(15 * time.Second))
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		query := append([]byte(nil), buf[:n]...)
		wg.Go(func() {
			if answer := e.resolve(query); answer != nil {
				_, _ = conn.Write(truncate(query, answer))
			}
		})
	}
}

// resolve answers one DNS query, or returns nil if it is not one.
func (e *Engine) resolve(query []byte) []byte {
	q, err := question(query)
	if err != nil {
		return nil
	}
	e.lookups.Add(1)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sys, up := e.sys.Load(), e.up.Load()
	var answer []byte
	if up == nil || !up.reachable || sys.Proxy.Bypass.MatchName(q.Name.String()) {
		// While the proxy is down its app still needs names to reconnect.
		// Everything else stays blocked, so only the lookups themselves go direct.
		answer, err = directQuery(ctx, e.dialPhysical, sys.DNS, query)
	} else if q.Type == dnsmessage.TypeAAAA && !up.ipv6 {
		return emptyReply(query, dnsmessage.RCodeSuccess)
	} else {
		answer, err = e.resolver.dohQuery(ctx, query)
		if err != nil && !e.proxyAnswers(ctx, up.Upstream) {
			// It went down since the last Refresh. Failing now would outlast that:
			// macOS caches the failure, and the proxy app could not reconnect.
			answer, err = directQuery(ctx, e.dialPhysical, sys.DNS, query)
		}
	}
	if err != nil {
		return emptyReply(query, dnsmessage.RCodeServerFailure)
	}
	e.resolver.remember(answer)
	return answer
}
