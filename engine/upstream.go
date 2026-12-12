package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"
)

type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

var errProxyUnreachable = errors.New("proxy unreachable")

// DialTCP opens a connection to target through the proxy. target may be a host
// name or an address.
func (u Upstream) DialTCP(ctx context.Context, dial dialFunc, target string) (net.Conn, error) {
	conn, err := dial(ctx, "tcp", u.Addr())
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errProxyUnreachable, err)
	}
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Unix(1, 0)) })
	var out net.Conn
	if u.Kind == ProxySOCKS {
		out = conn
		if err = socksGreet(conn); err == nil {
			_, err = socksRequest(conn, 1, target)
		}
	} else {
		out, err = httpConnect(conn, target)
	}
	if !stop() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	return out, nil
}

func httpConnect(conn net.Conn, target string) (net.Conn, error) {
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusProxyAuthRequired {
		return nil, errors.New("proxy requires a password, which is not supported")
	}
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("proxy answered %s", resp.Status)
	}
	if br.Buffered() == 0 {
		return conn, nil
	}
	return &bufferedConn{Conn: conn, r: br}, nil
}

// bufferedConn returns bytes that arrived together with the CONNECT response.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }
func (c *bufferedConn) CloseWrite() error          { return closeWrite(c.Conn) }

func closeWrite(c net.Conn) error {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Close()
}

func socksGreet(conn net.Conn) error {
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		return err
	}
	var r [2]byte
	if _, err := io.ReadFull(conn, r[:]); err != nil {
		return err
	}
	if r[0] != 5 {
		return errors.New("not a SOCKS5 proxy")
	}
	if r[1] != 0 {
		return errors.New("proxy requires a password, which is not supported")
	}
	return nil
}

func socksAddr(b []byte, target string) ([]byte, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return nil, err
	}
	if a, err := netip.ParseAddr(host); err != nil {
		if len(host) > 255 {
			return nil, errors.New("host name too long")
		}
		b = append(append(b, 3, byte(len(host))), host...)
	} else if a = a.Unmap(); a.Is4() {
		b = append(append(b, 1), a.AsSlice()...)
	} else {
		b = append(append(b, 4), a.AsSlice()...)
	}
	return binary.BigEndian.AppendUint16(b, uint16(p)), nil
}

func socksRequest(conn net.Conn, cmd byte, target string) (netip.AddrPort, error) {
	var bound netip.AddrPort
	req, err := socksAddr([]byte{5, cmd, 0}, target)
	if err != nil {
		return bound, err
	}
	if _, err := conn.Write(req); err != nil {
		return bound, err
	}
	var h [4]byte
	if _, err := io.ReadFull(conn, h[:]); err != nil {
		return bound, err
	}
	if h[1] != 0 {
		return bound, fmt.Errorf("SOCKS error %d", h[1])
	}
	size := map[byte]int{1: 4, 4: 16}[h[3]]
	if h[3] == 3 {
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return bound, err
		}
		size = int(l[0])
	} else if size == 0 {
		return bound, errors.New("malformed SOCKS reply")
	}
	rest := make([]byte, size+2)
	if _, err := io.ReadFull(conn, rest); err != nil {
		return bound, err
	}
	if a, ok := netip.AddrFromSlice(rest[:size]); ok && h[3] != 3 {
		bound = netip.AddrPortFrom(a.Unmap(), binary.BigEndian.Uint16(rest[size:]))
	}
	return bound, nil
}

// DialUDP relays datagrams for target through a SOCKS5 UDP association.
func (u Upstream) DialUDP(ctx context.Context, dial dialFunc, target netip.AddrPort) (net.Conn, error) {
	if u.Kind != ProxySOCKS {
		return nil, errors.New("HTTP proxies cannot carry UDP")
	}
	ctrl, err := dial(ctx, "tcp", u.Addr())
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errProxyUnreachable, err)
	}
	stop := context.AfterFunc(ctx, func() { ctrl.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	fail := func(err error) (net.Conn, error) { ctrl.Close(); return nil, err }
	if err := socksGreet(ctrl); err != nil {
		return fail(err)
	}
	relay, err := socksRequest(ctrl, 3, "0.0.0.0:0")
	if err != nil {
		return fail(err)
	}
	host := u.Host
	if relay.IsValid() && !relay.Addr().IsUnspecified() {
		host = relay.Addr().String()
	}
	if relay.Port() == 0 {
		return fail(errors.New("proxy gave no UDP relay address"))
	}
	conn, err := dial(ctx, "udp", net.JoinHostPort(host, strconv.Itoa(int(relay.Port()))))
	if err != nil {
		return fail(err)
	}
	head, err := socksAddr([]byte{0, 0, 0}, target.String())
	if err != nil {
		conn.Close()
		return fail(err)
	}
	c := &socksUDPConn{Conn: conn, ctrl: ctrl, head: head}
	// The association lives exactly as long as its control connection.
	go func() { io.Copy(io.Discard, ctrl); c.Close() }()
	return c, nil
}

type socksUDPConn struct {
	net.Conn
	ctrl net.Conn
	head []byte
}

func (c *socksUDPConn) Write(p []byte) (int, error) {
	if _, err := c.Conn.Write(append(c.head[:len(c.head):len(c.head)], p...)); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *socksUDPConn) Read(p []byte) (int, error) {
	buf := make([]byte, 65535)
	for {
		n, err := c.Conn.Read(buf)
		if err != nil {
			return 0, err
		}
		if n < 5 || buf[2] != 0 { // fragments are not supported
			continue
		}
		skip := map[byte]int{1: 10, 3: 7 + int(buf[4]), 4: 22}[buf[3]]
		if skip == 0 || n < skip {
			continue
		}
		return copy(p, buf[skip:n]), nil
	}
}

func (c *socksUDPConn) Close() error { c.ctrl.Close(); return c.Conn.Close() }
