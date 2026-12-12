package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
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
)

// fakeTUN is a second network stack playing the part of this Mac.
type fakeTUN struct {
	stack  *stack.Stack
	ep     *channel.Endpoint
	ctx    context.Context
	cancel context.CancelFunc
	icmp   chan []byte // ICMP packets received from the engine
}

func newFakeTUN(t *testing.T) *fakeTUN {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	ep := channel.New(1024, tunMTU, "")
	if err := s.CreateNIC(nic, ep); err != nil {
		t.Fatal(err)
	}
	for _, a := range []netip.Addr{tunAddr4, tunAddr6} {
		var proto tcpip.NetworkProtocolNumber = header.IPv4ProtocolNumber
		if a.Is6() {
			proto = header.IPv6ProtocolNumber
		}
		pa := tcpip.ProtocolAddress{Protocol: proto, AddressWithPrefix: netip.PrefixFrom(a, a.BitLen())}
		if err := s.AddProtocolAddress(nic, pa, stack.AddressProperties{}); err != nil {
			t.Fatal(err)
		}
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nic}, {Destination: header.IPv6EmptySubnet, NIC: nic}})
	ctx, cancel := context.WithCancel(context.Background())
	return &fakeTUN{s, ep, ctx, cancel, make(chan []byte, 16)}
}

func (f *fakeTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	pkt := f.ep.ReadContext(f.ctx)
	if pkt == nil {
		return 0, os.ErrClosed
	}
	defer pkt.DecRef()
	n := 0
	for _, s := range pkt.AsSlices() {
		n += copy(bufs[0][offset+n:], s)
	}
	sizes[0] = n
	return 1, nil
}

func (f *fakeTUN) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		p := b[offset:]
		if p[0]>>4 == 4 && p[9] == 1 || p[0]>>4 == 6 && p[6] == 58 {
			select {
			case f.icmp <- bytes.Clone(p):
			default:
			}
		}
		var proto tcpip.NetworkProtocolNumber = header.IPv4ProtocolNumber
		if p[0]>>4 == 6 {
			proto = header.IPv6ProtocolNumber
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(p)})
		f.ep.InjectInbound(proto, pkt)
		pkt.DecRef()
	}
	return len(bufs), nil
}
func (f *fakeTUN) File() *os.File           { return nil }
func (f *fakeTUN) MTU() (int, error)        { return tunMTU, nil }
func (f *fakeTUN) Name() (string, error)    { return "fake", nil }
func (f *fakeTUN) Events() <-chan tun.Event { return nil }
func (f *fakeTUN) BatchSize() int           { return 1 }
func (f *fakeTUN) Close() error             { f.cancel(); return nil }

func (f *fakeTUN) full(addr string) (tcpip.FullAddress, tcpip.NetworkProtocolNumber) {
	ap := netip.MustParseAddrPort(addr)
	var proto tcpip.NetworkProtocolNumber = header.IPv4ProtocolNumber
	if ap.Addr().Is6() {
		proto = header.IPv6ProtocolNumber
	}
	return tcpip.FullAddress{NIC: nic, Addr: tcpip.AddrFromSlice(ap.Addr().AsSlice()), Port: ap.Port()}, proto
}

func (f *fakeTUN) dialTCP(t *testing.T, addr string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	fa, proto := f.full(addr)
	return gonet.DialContextTCP(ctx, f.stack, fa, proto)
}

func (f *fakeTUN) dialUDP(t *testing.T, addr string) net.Conn {
	fa, proto := f.full(addr)
	c, err := gonet.DialUDP(f.stack, nil, &fa, proto)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(5 * time.Second))
	return c
}

// fakeProxy serves HTTP CONNECT and SOCKS5 (with UDP) on one port. It sends every
// target to a local echo server and records what was asked for.
type fakeProxy struct {
	ln       net.Listener
	route    func(target string) string // "" refuses
	mu       sync.Mutex
	targets  []string
	udpRelay bool
}

func startProxy(t *testing.T, route func(string) string) *fakeProxy {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &fakeProxy{ln: ln, route: route, udpRelay: true}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go p.serve(c)
		}
	}()
	return p
}

func (p *fakeProxy) port() uint16 { return uint16(p.ln.Addr().(*net.TCPAddr).Port) }

func (p *fakeProxy) saw(target string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, t := range p.targets {
		if t == target {
			return true
		}
	}
	return false
}

func (p *fakeProxy) open(target string) net.Conn {
	p.mu.Lock()
	p.targets = append(p.targets, target)
	p.mu.Unlock()
	if to := p.route(target); to != "" {
		if c, err := net.Dial("tcp", to); err == nil {
			return c
		}
	}
	return nil
}

func (p *fakeProxy) serve(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	var up net.Conn
	if first[0] == 5 {
		io.CopyN(io.Discard, br, 3)
		c.Write([]byte{5, 0})
		var h [4]byte
		io.ReadFull(br, h[:])
		var host string
		if h[3] == 3 {
			n, _ := br.ReadByte()
			b := make([]byte, n)
			io.ReadFull(br, b)
			host = string(b)
		} else {
			b := make([]byte, map[byte]int{1: 4, 4: 16}[h[3]])
			io.ReadFull(br, b)
			host = net.IP(b).String()
		}
		var pb [2]byte
		io.ReadFull(br, pb[:])
		if h[1] == 3 {
			if !p.udpRelay {
				c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
				return
			}
			pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
			defer pc.Close()
			go func() { // echoes datagrams, SOCKS header included
				b := make([]byte, 2048)
				for {
					n, a, err := pc.ReadFrom(b)
					if err != nil {
						return
					}
					pc.WriteTo(b[:n], a)
				}
			}()
			c.Write(binary.BigEndian.AppendUint16([]byte{5, 0, 0, 1, 0, 0, 0, 0}, uint16(pc.LocalAddr().(*net.UDPAddr).Port)))
			io.Copy(io.Discard, br)
			return
		}
		if up = p.open(netip.AddrPortFrom(netip.MustParseAddr(host), binary.BigEndian.Uint16(pb[:])).String()); up == nil {
			c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	} else {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		if up = p.open(req.Host); up == nil {
			io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
			return
		}
		io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
	}
	defer up.Close()
	go func() { io.Copy(up, br); closeWrite(up) }()
	io.Copy(c, up)
	closeWrite(c)
}

func startEcho(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	return ln.Addr().String()
}

type rig struct {
	*Engine
	mac   *fakeTUN
	state *SystemState
}

func newRig(t *testing.T, up *Upstream, bypass ...string) *rig {
	allowUnbound = true
	st := &SystemState{Proxy: ProxySettings{Upstream: up, Bypass: parseBypass(bypass)}}
	e := newEngine(newEvents(io.Discard), func() SystemState { return *st })
	e.owner.allPIDs = func() []int32 { return nil } // the proxy runs inside this test process
	e.Refresh(t.Context())
	mac := newFakeTUN(t)
	ns, err := newNetstack(mac, e)
	if err != nil {
		t.Fatal(err)
	}
	go ns.Run()
	t.Cleanup(ns.Close)
	return &rig{e, mac, st}
}

func v4only(echo string) func(string) string {
	return func(target string) string {
		if strings.HasPrefix(target, "[") {
			return ""
		}
		return echo
	}
}

func checkEcho(t *testing.T, c net.Conn, size int) {
	t.Helper()
	want := make([]byte, size)
	rand.Read(want)
	go func() { c.Write(want); closeWrite(c) }() // EOF must travel there and back
	c.SetReadDeadline(time.Now().Add(20 * time.Second))
	got, err := io.ReadAll(c)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("got %d of %d bytes, err %v", len(got), size, err)
	}
}

func TestTCPThroughProxy(t *testing.T) {
	for _, kind := range []ProxyKind{ProxyHTTP, ProxySOCKS} {
		t.Run(string(kind), func(t *testing.T) {
			p := startProxy(t, v4only(startEcho(t)))
			r := newRig(t, &Upstream{kind, "127.0.0.1", p.port()})
			c, err := r.mac.dialTCP(t, "203.0.113.5:4433")
			if err != nil {
				t.Fatal(err)
			}
			checkEcho(t, c, 8<<20)
			if !p.saw("203.0.113.5:4433") {
				t.Fatal("the proxy was not asked for the target")
			}
			if r.sent.Load() != 8<<20 || r.received.Load() != 8<<20 {
				t.Fatalf("counted %d sent, %d received", r.sent.Load(), r.received.Load())
			}
		})
	}
}

func TestManyConnections(t *testing.T) {
	p := startProxy(t, v4only(startEcho(t)))
	r := newRig(t, &Upstream{ProxyHTTP, "127.0.0.1", p.port()})
	var wg sync.WaitGroup
	for range 200 {
		wg.Go(func() {
			c, err := r.mac.dialTCP(t, "203.0.113.5:80")
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			msg := []byte("hello")
			c.Write(msg)
			if _, err := io.ReadFull(c, msg); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
}

func TestRefusedTargetIsRefused(t *testing.T) {
	p := startProxy(t, v4only(startEcho(t)))
	r := newRig(t, &Upstream{ProxyHTTP, "127.0.0.1", p.port()})
	start := time.Now()
	if _, err := r.mac.dialTCP(t, "[2001:db8::1]:443"); err == nil {
		t.Fatal("connected although the proxy refused")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("refusal was slow, so apps would not fall back to IPv4 promptly")
	}
}

func TestNothingLeaksWithoutProxy(t *testing.T) {
	echo := startEcho(t)
	p := startProxy(t, v4only(echo))
	r := newRig(t, &Upstream{ProxyHTTP, "127.0.0.1", p.port()})
	r.state.Proxy.Upstream = nil
	r.Refresh(t.Context())
	if _, err := r.mac.dialTCP(t, "203.0.113.5:80"); err == nil {
		t.Fatal("connected with no proxy set")
	}
	r.state.Proxy.Upstream = &Upstream{ProxyHTTP, "127.0.0.1", p.port()}
	r.Refresh(t.Context())
	c, err := r.mac.dialTCP(t, "203.0.113.5:80")
	if err != nil {
		t.Fatal("did not recover when the proxy came back:", err)
	}
	checkEcho(t, c, 1000)
}

func TestBypassAndOwnerGoDirect(t *testing.T) {
	echo := startEcho(t)
	p := startProxy(t, v4only(echo))
	r := newRig(t, &Upstream{ProxyHTTP, "127.0.0.1", p.port()}, "127.0.0.0/8", "10/8", "*.corp.example")
	check := func(dst string, want Route) {
		t.Helper()
		f := Flow{Src: netip.MustParseAddrPort("198.18.0.1:5000"), Dst: netip.MustParseAddrPort(dst)}
		if got, why := r.decide(f); got != want {
			t.Errorf("%s: %s (%s), want %s", dst, got, why, want)
		}
	}
	check("10.1.2.3:80", RouteDirect)
	check("203.0.113.5:80", RouteProxy)
	r.resolver.names[netip.MustParseAddr("203.0.113.5")] = "git.corp.example"
	check("203.0.113.5:80", RouteDirect)

	check("203.0.113.9:443", RouteProxy)
	r.owner.listeners = []int32{42}
	r.owner.sockets = func(pids []int32) []sockInfo {
		if len(pids) == 1 && pids[0] == 42 {
			return []sockInfo{{pid: 42, port: 5000}}
		}
		return nil
	}
	check("203.0.113.9:443", RouteDirect)
	// The same port number in the other protocol is a different socket.
	f := Flow{UDP: true, Src: netip.MustParseAddrPort("198.18.0.1:5000"), Dst: netip.MustParseAddrPort("203.0.113.9:443")}
	if got, _ := r.decide(f); got != RouteBlock {
		t.Errorf("UDP: %s", got)
	}
}

func TestUDP(t *testing.T) {
	p := startProxy(t, v4only(startEcho(t)))
	t.Run("SOCKS relay", func(t *testing.T) {
		r := newRig(t, &Upstream{ProxySOCKS, "127.0.0.1", p.port()})
		if !r.up.Load().udp {
			t.Fatal("UDP support not detected")
		}
		c := r.mac.dialUDP(t, "203.0.113.5:443")
		for _, msg := range []string{"one", "two"} {
			c.Write([]byte(msg))
			buf := make([]byte, 100)
			if n, err := c.Read(buf); err != nil || string(buf[:n]) != msg {
				t.Fatalf("got %q, %v", buf[:n], err)
			}
		}
	})
	t.Run("HTTP rejects at once", func(t *testing.T) {
		r := newRig(t, &Upstream{ProxyHTTP, "127.0.0.1", p.port()})
		for _, dst := range []string{"203.0.113.5:443", "[2001:db8::1]:443"} {
			r.mac.dialUDP(t, dst).Write([]byte("quic"))
			select {
			case p := <-r.mac.icmp:
				typ, code, want := p[20], p[21], [2]byte{3, 3}
				if p[0]>>4 == 6 {
					typ, code, want = p[40], p[41], [2]byte{1, 4}
				}
				if [2]byte{typ, code} != want {
					t.Fatalf("%s: ICMP type %d code %d, want port unreachable", dst, typ, code)
				}
			case <-time.After(time.Second):
				t.Fatalf("%s: not rejected, so QUIC would stall instead of falling back to TCP", dst)
			}
		}
	})
	t.Run("direct when allowed", func(t *testing.T) {
		pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
		defer pc.Close()
		go func() {
			b := make([]byte, 100)
			n, a, _ := pc.ReadFrom(b)
			pc.WriteTo(b[:n], a)
		}()
		r := newRig(t, &Upstream{ProxyHTTP, "127.0.0.1", p.port()})
		r.udpDirect.Store(true)
		// gvisor drops loopback destinations as martian, so check the relay itself.
		out, err := r.dialPhysical(t.Context(), "udp", pc.LocalAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		a, b := net.Pipe()
		go r.relayUDP(b, out)
		a.Write([]byte("hi"))
		buf := make([]byte, 10)
		if n, err := a.Read(buf); err != nil || string(buf[:n]) != "hi" {
			t.Fatalf("got %q, %v", buf[:n], err)
		}
		a.Close()
		if got, _ := r.decide(Flow{UDP: true, Dst: netip.MustParseAddrPort("203.0.113.5:443")}); got != RouteDirect {
			t.Fatal(got)
		}
	})
}

func dnsQuery(name string, typ dnsmessage.Type) []byte {
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: 0x1234, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET}}}
	b, _ := m.Pack()
	return b
}

func TestDNSGoesThroughProxy(t *testing.T) {
	big := false
	doh := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		q, _ := io.ReadAll(req.Body)
		var m dnsmessage.Message
		m.Unpack(q)
		m.Response = true
		n := 1
		if big {
			n = 60
		}
		for i := range n {
			m.Answers = append(m.Answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: [4]byte{203, 0, 113, byte(7 + i)}}})
		}
		b, _ := m.Pack()
		w.Write(b)
	}))
	doh.EnableHTTP2 = true
	doh.StartTLS()
	defer doh.Close()
	p := startProxy(t, func(target string) string {
		if target == "192.0.2.53:443" {
			return doh.Listener.Addr().String()
		}
		return ""
	})
	r := newRig(t, &Upstream{ProxyHTTP, "127.0.0.1", p.port()})
	r.resolver.servers = []string{"https://192.0.2.1/dns-query", "https://192.0.2.53/dns-query"} // the first is down
	r.resolver.trans.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}

	ask := func(q []byte) dnsmessage.Message {
		t.Helper()
		c := r.mac.dialUDP(t, "8.8.8.8:53") // a server hard-coded by some app
		c.Write(q)
		buf := make([]byte, 2000)
		n, err := c.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		var m dnsmessage.Message
		if err := m.Unpack(buf[:n]); err != nil || m.ID != 0x1234 {
			t.Fatalf("bad answer %v: %v", m, err)
		}
		return m
	}
	if m := ask(dnsQuery("example.com.", dnsmessage.TypeA)); len(m.Answers) != 1 {
		t.Fatalf("answers: %v", m.Answers)
	}
	if got := r.resolver.NameOf(netip.MustParseAddr("203.0.113.7")); got != "example.com" {
		t.Fatalf("remembered %q", got)
	}
	if m := ask(dnsQuery("example.com.", dnsmessage.TypeAAAA)); len(m.Answers) != 0 || m.RCode != dnsmessage.RCodeSuccess {
		t.Fatal("AAAA must be empty when the proxy has no IPv6")
	}
	big = true
	if m := ask(dnsQuery("big.example.", dnsmessage.TypeA)); !m.Truncated {
		t.Fatal("a large answer must be truncated over UDP")
	}
	c, err := r.mac.dialTCP(t, "198.18.0.2:53")
	if err != nil {
		t.Fatal(err)
	}
	q := dnsQuery("big.example.", dnsmessage.TypeA)
	c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...))
	var l [2]byte
	io.ReadFull(c, l[:])
	b := make([]byte, binary.BigEndian.Uint16(l[:]))
	io.ReadFull(c, b)
	var m dnsmessage.Message
	if err := m.Unpack(b); err != nil || len(m.Answers) != 60 {
		t.Fatalf("over TCP: %d answers, %v", len(m.Answers), err)
	}
}

func TestParseProxySettings(t *testing.T) {
	s := parseProxySettings(map[string]any{
		"HTTPEnable": 1.0, "HTTPProxy": "127.0.0.1", "HTTPPort": 1.0,
		"HTTPSEnable": 1.0, "HTTPSProxy": "127.0.0.1", "HTTPSPort": 2.0,
		"SOCKSEnable": 0.0, "SOCKSProxy": "127.0.0.1", "SOCKSPort": 3.0,
		"ExceptionsList": []any{"169.254/16", "192.168.*", ".lan", "::1", "Host.Example"}})
	if s.Upstream == nil || *s.Upstream != (Upstream{ProxyHTTP, "127.0.0.1", 2}) {
		t.Fatalf("%+v", s.Upstream)
	}
	for a, want := range map[string]bool{"169.254.9.9": true, "192.168.4.4": true, "8.8.8.8": false, "::1": true} {
		if s.Bypass.MatchAddr(netip.MustParseAddr(a)) != want {
			t.Error(a)
		}
	}
	for n, want := range map[string]bool{"nas.lan": true, "host.example.": true, "a.host.example": false, "": false} {
		if s.Bypass.MatchName(n) != want {
			t.Error(n)
		}
	}
	if s := parseProxySettings(map[string]any{"ProxyAutoConfigEnable": 1.0}); s.Upstream != nil || !s.PAC {
		t.Error("PAC not detected")
	}
}

// A proxy app that switches servers stops its proxy and at once looks up its own
// API. macOS caches a failed answer, so even one SERVFAIL here strands the app.
func TestDNSSurvivesProxyStopping(t *testing.T) {
	answerWith := func(q []byte, last byte) []byte {
		var m dnsmessage.Message
		m.Unpack(q)
		m.Response = true
		m.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.AResource{A: [4]byte{203, 0, 113, last}}}}
		b, _ := m.Pack()
		return b
	}
	const viaProxy, direct = 1, 2
	doh := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		q, _ := io.ReadAll(req.Body)
		w.Write(answerWith(q, viaProxy))
	}))
	doh.EnableHTTP2 = true
	doh.StartTLS()
	defer doh.Close()
	local, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	go func() {
		b := make([]byte, 2048)
		for {
			n, a, err := local.ReadFrom(b)
			if err != nil {
				return
			}
			local.WriteTo(answerWith(b[:n], direct), a)
		}
	}()
	defer func(p uint16) { dnsPort = p }(dnsPort)
	dnsPort = uint16(local.LocalAddr().(*net.UDPAddr).Port)

	var dohDown atomic.Bool
	p := startProxy(t, func(target string) string {
		if target == "192.0.2.53:443" && !dohDown.Load() {
			return doh.Listener.Addr().String()
		}
		return ""
	})
	r := newRig(t, &Upstream{ProxyHTTP, "127.0.0.1", p.port()})
	r.state.DNS = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	r.Refresh(t.Context())
	r.resolver.servers = []string{"https://192.0.2.53/dns-query"}
	r.resolver.trans.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}

	check := func(when string, code dnsmessage.RCode, last byte) {
		t.Helper()
		var m dnsmessage.Message
		if err := m.Unpack(r.resolve(dnsQuery("api.example.", dnsmessage.TypeA))); err != nil {
			t.Fatal(err)
		}
		if m.RCode != code {
			t.Fatalf("%s: %v, want %v", when, m.RCode, code)
		}
		if code == dnsmessage.RCodeSuccess && m.Answers[0].Body.(*dnsmessage.AResource).A[3] != last {
			t.Fatalf("%s: answered by the wrong resolver: %v", when, m.Answers)
		}
	}
	check("proxy up", dnsmessage.RCodeSuccess, viaProxy)

	// A working proxy that cannot reach the resolver is no reason to go around it.
	dohDown.Store(true)
	doh.CloseClientConnections()
	check("resolver down", dnsmessage.RCodeServerFailure, 0)
	dohDown.Store(false)
	check("resolver back", dnsmessage.RCodeSuccess, viaProxy)

	// The proxy stops. No Refresh: the engine has not noticed yet.
	p.ln.Close()
	doh.CloseClientConnections()
	check("proxy just stopped", dnsmessage.RCodeSuccess, direct)
}

func TestOwnerFindsThisProcess(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	uc, _ := net.ListenPacket("udp", ":0")
	defer uc.Close()
	cc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	found := false
	for _, s := range scanSockets([]int32{int32(os.Getpid())}) {
		found = found || s.connected && netip.AddrPortFrom(s.local, s.port) == cc.LocalAddr().(*net.TCPAddr).AddrPort() && s.remote.IsLoopback()
	}
	if !found {
		t.Fatal("connected socket addresses not read correctly")
	}
	o := newOwner()
	o.Locate(uint16(ln.Addr().(*net.TCPAddr).Port))
	port := uint16(uc.LocalAddr().(*net.UDPAddr).Port)
	if !o.Owns(true, port) || o.Owns(false, port) {
		t.Fatalf("socket not attributed; owner %q, listeners %v", o.Name(), o.listeners)
	}
}

func TestOutside(t *testing.T) {
	p := startProxy(t, v4only(startEcho(t)))
	r := newRig(t, &Upstream{ProxyHTTP, "127.0.0.1", p.port()}, "203.0.113.0/24")
	me := netip.MustParseAddr("192.168.1.50")
	for _, c := range []struct {
		local, remote string
		connected     bool
		want          bool
	}{
		{"192.168.1.50", "162.159.133.234", true, true},
		{"192.168.1.50", "162.159.133.234", false, false},
		{"198.18.0.1", "162.159.133.234", true, false}, // inside the tunnel
		{"192.168.1.50", "192.168.1.1", true, false},
		{"192.168.1.50", "203.0.113.9", true, false}, // bypass list
	} {
		s := sockInfo{pid: 1, connected: c.connected, local: netip.MustParseAddr(c.local), remote: netip.MustParseAddr(c.remote)}
		if got := r.isOutside(s, []netip.Addr{me}); got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
	for path, want := range map[string]string{
		"/Users/x/.local/share/claude/versions/2.1.3": "claude",
		"/Library/SystemExtensions/ID/io.tailscale.ipn.macsys.network-extension.systemextension/Contents/MacOS/io.tailscale.ipn.macsys.network-extension": "Tailscale",
	} {
		if got := programName(path); got != want {
			t.Errorf("name %q, want %q", got, want)
		}
	}
}

func TestAppCommands(t *testing.T) {
	e := newEngine(newEvents(io.Discard), func() SystemState { return SystemState{} })
	app, engine := net.Pipe()
	done := make(chan struct{})
	go func() { e.obey(engine); close(done) }()
	io.WriteString(app, "garbage\n{\"cmd\":\"udp-direct\",\"allow\":true}\n{\"cmd\":\"stop\"}\n")
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("did not stop")
	}
	if !e.udpDirect.Load() {
		t.Fatal("UDP setting ignored")
	}
}

func TestDetach(t *testing.T) {
	if os.Getenv("TEST_DETACH") != "" {
		detach()
		fmt.Println("own group:", syscall.Getpgrp() == os.Getpid())
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestDetach$")
	cmd.Env = append(os.Environ(), "TEST_DETACH=1")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "own group: true") {
		t.Fatalf("%v: %s", err, out)
	}
}

func TestBundleOf(t *testing.T) {
	for path, want := range map[string]string{
		"/Applications/X.app/Contents/MacOS/engine":                               "/Applications/X.app/",
		"/Applications/X.app/Contents/Frameworks/H.app/Contents/MacOS/H":          "/Applications/X.app/",
		"/opt/homebrew/F/Versions/3.1/Resources/Python.app/Contents/MacOS/Python": "",
		"/usr/bin/ssh": "",
	} {
		if got := bundleOf(path); got != want {
			t.Errorf("%s: %q", path, got)
		}
	}
}

// Run with LIVE=1 to send real traffic through this Mac's system proxy.
func TestLive(t *testing.T) {
	if os.Getenv("LIVE") == "" {
		t.Skip("set LIVE=1")
	}
	allowUnbound = false
	e := newEngine(newEvents(os.Stderr), readSystemState)
	e.Refresh(t.Context())
	if e.up.Load() == nil {
		t.Skip("no system proxy")
	}
	t.Logf("status %+v, dns %v", e.status("fake"), e.sys.Load().DNS)
	mac := newFakeTUN(t)
	ns, err := newNetstack(mac, e)
	if err != nil {
		t.Fatal(err)
	}
	defer ns.Close()
	go ns.Run()
	c := mac.dialUDP(t, "198.18.0.2:53")
	c.Write(dnsQuery("api.ipify.org.", dnsmessage.TypeA))
	buf := make([]byte, 2000)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	var m dnsmessage.Message
	m.Unpack(buf[:n])
	var ip string
	for _, a := range m.Answers {
		if r, ok := a.Body.(*dnsmessage.AResource); ok {
			ip = netip.AddrFrom4(r.A).String()
		}
	}
	client := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) { return mac.dialTCP(t, ip+":443") }}}
	resp, err := client.Get("https://api.ipify.org")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	t.Logf("exit IP through the tunnel: %s", body)
	time.Sleep(time.Second)
}
