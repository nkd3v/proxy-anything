package main

import (
	"net"
	"net/netip"
	"os"
	"slices"
)

// Outside names the programs that hold connections on the physical network.
// macOS leaves connections that were open before the tunnel where they are, and
// a program may also bind to the physical network on purpose, as other VPNs do.
func (e *Engine) Outside() []string {
	sys := e.sys.Load()
	var local []netip.Addr
	for _, name := range []string{sys.IF4, sys.IF6} {
		ifi, err := net.InterfaceByName(name)
		if err != nil {
			continue
		}
		addrs, _ := ifi.Addrs()
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				local = append(local, p.Addr().Unmap())
			}
		}
	}
	names := []string{}
	for _, s := range scanSockets(listPIDs()) {
		if !e.isOutside(s, local) {
			continue
		}
		path := pidPath(s.pid)
		if name := programName(path); name != "" && !e.owner.ownsPID(s.pid, path) && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

func (e *Engine) isOutside(s sockInfo, local []netip.Addr) bool {
	if !s.connected || s.pid == int32(os.Getpid()) || !slices.Contains(local, s.local) {
		return false
	}
	r := s.remote
	if !r.IsGlobalUnicast() || r.IsPrivate() || slices.Contains(local, r) || e.sys.Load().Proxy.Bypass.MatchAddr(r) {
		return false
	}
	up := e.up.Load()
	return up == nil || !slices.Contains(up.addrs, r)
}
