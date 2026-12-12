// The engine behind Proxy Anything: a utun interface whose traffic is carried by
// the macOS system proxy. It must run as root.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"
)

type statusEvent struct {
	Type      string   `json:"type"`
	Interface string   `json:"interface"`
	Proxy     string   `json:"proxy"` // "" when no system proxy is set
	Kind      string   `json:"kind"`
	ProxyApp  string   `json:"proxyApp"`
	Reachable bool     `json:"reachable"`
	UDP       bool     `json:"udp"`
	IPv6      bool     `json:"ipv6"`
	PAC       bool     `json:"pac"`
	Captured  bool     `json:"captured"` // false: traffic is getting around the tunnel
	Outside   []string `json:"outside"`  // programs still connected around the tunnel
	Sent      int64    `json:"sent"`
	Received  int64    `json:"received"`
	Active    int64    `json:"active"`
	Lookups   int64    `json:"lookups"`
}

type command struct {
	Cmd   string `json:"cmd"`
	Allow bool   `json:"allow"`
}

func main() {
	control := flag.String("control", "", "Unix socket of the app; the engine stops when it closes (default: stdout, stop with Ctrl-C)")
	routes := flag.String("routes", strings.Join(defaultRoutes, ","), "networks to capture")
	noDNS := flag.Bool("no-dns", false, "leave the system DNS settings alone")
	udpDirect := flag.Bool("udp-direct", false, "send UDP directly when the proxy cannot carry it")
	flag.Parse()

	var out io.Writer = os.Stdout
	var in io.Reader
	if *control != "" {
		detach()
		conn, err := net.Dial("unix", *control)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		out, in = conn, conn
	}
	events := newEvents(out)
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer cancel()
	// A closed control socket must end the engine, not kill it mid-write.
	signal.Ignore(syscall.SIGPIPE)

	if err := serve(ctx, cancel, events, in, strings.Split(*routes, ","), !*noDNS, *udpDirect); err != nil {
		events.Send(map[string]string{"type": "error", "message": err.Error()})
		os.Exit(1)
	}
}

// detach leaves the process group of the macOS helper that ran us as root. The
// helper exits whenever memory runs short, and launchd then terminates its whole
// group. Our lifetime depends on the control socket instead.
func detach() {
	_, _ = syscall.Setsid() // fails only if we already lead a group of our own
}

func serve(ctx context.Context, cancel context.CancelFunc, events *Events, in io.Reader, routes []string, dns, udpDirect bool) error {
	if os.Geteuid() != 0 {
		return errors.New("creating a VPN interface requires administrator rights")
	}
	e := newEngine(events, readSystemState)
	e.udpDirect.Store(udpDirect)
	e.Refresh(ctx)
	if e.up.Load() == nil {
		return errors.New("no system proxy is set")
	}
	if in != nil {
		go func() {
			defer cancel()
			e.obey(in)
		}()
	}

	dev, ifname, err := openTUN()
	if err != nil {
		return err
	}
	ns, err := newNetstack(dev, e)
	if err != nil {
		dev.Close()
		return err
	}
	defer ns.Close()
	failed := make(chan error, 1)
	go func() { failed <- ns.Run() }()
	if err := addRoutes(ifname, routes); err != nil {
		return err
	}
	full := slices.Equal(routes, defaultRoutes)
	check := func() bool { return !full || captured() }
	if !check() {
		return errors.New("macOS is not sending traffic to the VPN interface; another VPN may be in the way")
	}
	// Our own connections need the physical network to stay reachable.
	if e.sys.Load().IF4 != "" {
		conn, err := e.dialPhysical(ctx, "udp", sampleAddrs[0]+":9")
		if err != nil {
			return fmt.Errorf("the physical network became unreachable: %w", err)
		}
		conn.Close()
	}
	if dns {
		if err := installDNS(tunPeer4); err != nil {
			return err
		}
		defer removeDNS()
	}

	go func() {
		for ctx.Err() == nil {
			e.Refresh(ctx)
			time.Sleep(2 * time.Second)
		}
	}()
	outside := []string{}
	var outsideAt time.Time
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		status := e.status(ifname)
		status.Captured = check()
		if full && time.Since(outsideAt) > 5*time.Second {
			outside, outsideAt = e.Outside(), time.Now()
		}
		status.Outside = outside
		events.Send(status)
		select {
		case <-ctx.Done():
			return nil
		case err := <-failed:
			if err == nil {
				err = errors.New("the VPN interface was closed")
			}
			return err
		case <-tick.C:
		}
	}
}

// obey follows the app's commands until it says stop or goes away.
func (e *Engine) obey(in io.Reader) {
	lines := bufio.NewScanner(in)
	for lines.Scan() {
		var c command
		if json.Unmarshal(lines.Bytes(), &c) != nil {
			continue
		}
		switch c.Cmd {
		case "stop":
			return
		case "udp-direct":
			e.udpDirect.Store(c.Allow)
		}
	}
}

func (e *Engine) status(ifname string) statusEvent {
	s := statusEvent{Type: "status", Interface: ifname, PAC: e.sys.Load().Proxy.PAC,
		Sent: e.sent.Load(), Received: e.received.Load(), Active: e.active.Load(), Lookups: e.lookups.Load()}
	if up := e.up.Load(); up != nil {
		s.Proxy, s.Kind, s.ProxyApp = up.Addr(), string(up.Kind), e.owner.Name()
		s.Reachable, s.UDP, s.IPv6 = up.reachable, up.udp, up.ipv6
	}
	return s
}
