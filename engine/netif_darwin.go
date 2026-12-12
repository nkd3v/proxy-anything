package main

import (
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

const tunMTU = 1500

var (
	tunAddr4 = netip.MustParseAddr("198.18.0.1")
	tunPeer4 = netip.MustParseAddr("198.18.0.2") // also the DNS server we advertise
	tunAddr6 = netip.MustParseAddr("fdb7:5a1e:9c03::1")

	// Together these beat the existing default route without replacing it, so the
	// original is intact the moment the interface disappears. The obvious 0.0.0.0/1
	// and ::/1 must not be used: the kernel takes any route to address zero for the
	// default route, after which sockets bound to the physical interface fail.
	defaultRoutes = []string{
		"1.0.0.0/8", "2.0.0.0/7", "4.0.0.0/6", "8.0.0.0/5", "16.0.0.0/4", "32.0.0.0/3", "64.0.0.0/2", "128.0.0.0/1",
		"64:ff9b::/96", "100::/8", "200::/7", "400::/6", "800::/5", "1000::/4", "2000::/3", "4000::/2", "8000::/1",
	}

	// Public addresses spread over the routes above, for checking them.
	sampleAddrs = []string{"1.1.1.1", "9.9.9.9", "45.90.28.0", "104.16.1.1", "172.64.1.1", "208.67.222.222", "2606:4700:4700::1111"}
)

func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func openTUN() (tun.Device, string, error) {
	dev, err := tun.CreateTUN("utun", tunMTU)
	if err != nil {
		return nil, "", err
	}
	name, err := dev.Name()
	if err == nil {
		err = run("/sbin/ifconfig", name, "inet", tunAddr4.String(), tunPeer4.String(), "netmask", "255.255.255.255", "mtu", fmt.Sprint(tunMTU), "up")
	}
	if err == nil {
		err = run("/sbin/ifconfig", name, "inet6", tunAddr6.String(), "prefixlen", "128")
	}
	if err != nil {
		dev.Close()
		return nil, "", err
	}
	return dev, name, nil
}

// addRoutes needs no counterpart: the kernel drops an interface's routes with it.
func addRoutes(ifname string, cidrs []string) error {
	for _, cidr := range cidrs {
		p, err := netip.ParsePrefix(cidr)
		if err != nil {
			return err
		}
		family := "-inet"
		if p.Addr().Is6() {
			family = "-inet6"
		}
		if err := run("/sbin/route", "-q", "-n", "add", family, p.Masked().String(), "-interface", ifname); err != nil {
			return err
		}
	}
	return nil
}

// bindTo pins a socket to a physical interface so it bypasses our own routes.
func bindTo(ifname string, v6 bool) func(string, string, syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		ifi, err := net.InterfaceByName(ifname)
		if err != nil {
			return err
		}
		var serr error
		err = c.Control(func(fd uintptr) {
			if v6 {
				serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, ifi.Index)
			} else {
				serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, ifi.Index)
			}
		})
		if err != nil {
			return err
		}
		return serr
	}
}

// captured reports whether ordinary sockets are routed into the tunnel.
// Connecting a UDP socket only looks up the route; nothing is sent.
func captured() bool {
	for _, a := range sampleAddrs {
		conn, err := net.Dial("udp", net.JoinHostPort(a, "9"))
		if err != nil {
			continue // no route at all cannot leak
		}
		local := conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
		conn.Close()
		if local != tunAddr4 && local != tunAddr6 {
			return false
		}
	}
	return true
}
