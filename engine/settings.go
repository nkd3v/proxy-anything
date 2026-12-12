package main

import (
	"net"
	"net/netip"
	"path"
	"strconv"
	"strings"
)

type ProxyKind string

const (
	ProxySOCKS ProxyKind = "SOCKS5"
	ProxyHTTP  ProxyKind = "HTTP"
)

// Upstream is the proxy server everything is sent to.
type Upstream struct {
	Kind ProxyKind
	Host string
	Port uint16
}

func (u Upstream) Addr() string { return net.JoinHostPort(u.Host, strconv.Itoa(int(u.Port))) }

func (u Upstream) Loopback() bool {
	if strings.EqualFold(u.Host, "localhost") {
		return true
	}
	a, err := netip.ParseAddr(u.Host)
	return err == nil && a.IsLoopback()
}

// ProxySettings is the macOS system proxy configuration, reduced to what applies
// to raw connections.
type ProxySettings struct {
	Upstream *Upstream
	Bypass   Bypass
	PAC      bool // only a PAC file or auto-discovery is configured
}

func parseProxySettings(m map[string]any) ProxySettings {
	num := func(k string) int { f, _ := m[k].(float64); return int(f) }
	var s ProxySettings
	// SOCKS is made for arbitrary connections, so it wins over HTTP CONNECT.
	for _, c := range []struct {
		prefix string
		kind   ProxyKind
	}{{"SOCKS", ProxySOCKS}, {"HTTPS", ProxyHTTP}, {"HTTP", ProxyHTTP}} {
		host, _ := m[c.prefix+"Proxy"].(string)
		port := num(c.prefix + "Port")
		if num(c.prefix+"Enable") == 1 && host != "" && port > 0 && port < 65536 {
			s.Upstream = &Upstream{c.kind, host, uint16(port)}
			break
		}
	}
	s.PAC = s.Upstream == nil && (num("ProxyAutoConfigEnable") == 1 || num("ProxyAutoDiscoveryEnable") == 1)
	s.Bypass = parseBypass(stringList(m["ExceptionsList"]))
	return s
}

func stringList(v any) []string {
	list, _ := v.([]any)
	var out []string
	for _, e := range list {
		if s, ok := e.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// Bypass is the "Bypass proxy settings for these hosts & domains" list.
type Bypass struct {
	prefixes []netip.Prefix
	patterns []string
}

func parseBypass(list []string) Bypass {
	var b Bypass
	for _, e := range list {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" {
			continue
		}
		if addr, bits, ok := strings.Cut(e, "/"); ok {
			// macOS accepts shortened networks such as 169.254/16.
			if !strings.Contains(addr, ":") {
				for strings.Count(addr, ".") < 3 {
					addr += ".0"
				}
			}
			if p, err := netip.ParsePrefix(addr + "/" + bits); err == nil {
				b.prefixes = append(b.prefixes, p.Masked())
			}
			continue
		}
		if a, err := netip.ParseAddr(e); err == nil {
			b.prefixes = append(b.prefixes, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		b.patterns = append(b.patterns, e)
	}
	return b
}

func (b Bypass) MatchName(name string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if name == "" {
		return false
	}
	for _, p := range b.patterns {
		if strings.HasPrefix(p, ".") && strings.HasSuffix(name, p) {
			return true
		}
		if ok, _ := path.Match(p, name); ok {
			return true
		}
	}
	return false
}

func (b Bypass) MatchAddr(a netip.Addr) bool {
	for _, p := range b.prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return b.MatchName(a.String()) // patterns such as 192.168.*
}
