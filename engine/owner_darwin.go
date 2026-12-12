package main

import (
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// Owner identifies the local program serving the system proxy. Its own traffic
// must leave through the physical network: sending it back into the proxy would
// loop. The whole app bundle is covered, so a proxy app can still sign in or
// reconnect while its proxy is down.
type Owner struct {
	mu        sync.Mutex
	bundle    string  // "/Applications/X.app/" or "" for a plain executable
	listeners []int32 // processes holding the listening socket
	name      string

	pids    []int32
	pidsAt  time.Time
	pathOf  func(int32) string
	allPIDs func() []int32
	sockets func([]int32) []sockInfo
}

func newOwner() *Owner {
	return &Owner{pathOf: pidPath, allPIDs: listPIDs, sockets: scanSockets}
}

// bundleOf returns the outermost .app directory. Interpreters that happen to
// live in a bundle are excluded, since exempting every Python script would leak.
func bundleOf(path string) string {
	i := strings.Index(path, ".app/")
	if i < 0 || strings.HasSuffix(path[:i], "/Python") {
		return ""
	}
	return path[:i+len(".app/")]
}

func programName(path string) string {
	if b := bundleOf(path); b != "" {
		return strings.TrimSuffix(filepath.Base(b), ".app")
	}
	if path == "" {
		return ""
	}
	// System extensions are named by bundle ID: io.tailscale.ipn... is Tailscale.
	if i := strings.Index(path, ".systemextension/"); i >= 0 {
		if id := strings.Split(filepath.Base(path[:i]), "."); len(id) > 2 && id[1] != "" {
			return strings.ToUpper(id[1][:1]) + id[1][1:]
		}
	}
	// Self-updating tools live in paths like claude/versions/2.1.3.
	if dir := filepath.Dir(path); filepath.Base(dir) == "versions" {
		return filepath.Base(filepath.Dir(dir))
	}
	return filepath.Base(path)
}

// Locate finds who listens on a loopback proxy port. If nobody does (the proxy
// is restarting) the previous bundle stays exempt.
func (o *Owner) Locate(port uint16) {
	var found []int32
	for _, s := range o.sockets(o.allPIDs()) {
		if s.listening && !s.udp && s.port == port && !slices.Contains(found, s.pid) {
			found = append(found, s.pid)
		}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.listeners = found
	o.pidsAt = time.Time{}
	if len(found) > 0 {
		path := o.pathOf(found[0])
		o.bundle, o.name = bundleOf(path), programName(path)
	}
}

func (o *Owner) Clear() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.bundle, o.name, o.listeners, o.pids = "", "", nil, nil
}

func (o *Owner) Name() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.name
}

// ownsPID reports whether a process belongs to the proxy program.
func (o *Owner) ownsPID(pid int32, path string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Contains(o.listeners, pid) || o.bundle != "" && strings.HasPrefix(path, o.bundle)
}

// Owns reports whether the local port belongs to the proxy program.
func (o *Owner) Owns(udp bool, port uint16) bool {
	o.mu.Lock()
	if o.bundle == "" && len(o.listeners) == 0 {
		o.mu.Unlock()
		return false
	}
	if time.Since(o.pidsAt) > 250*time.Millisecond {
		o.pids = slices.Clone(o.listeners)
		if o.bundle != "" {
			for _, pid := range o.allPIDs() {
				if !slices.Contains(o.pids, pid) && strings.HasPrefix(o.pathOf(pid), o.bundle) {
					o.pids = append(o.pids, pid)
				}
			}
		}
		o.pidsAt = time.Now()
	}
	pids := slices.Clone(o.pids)
	o.mu.Unlock()
	for _, s := range o.sockets(pids) {
		if s.udp == udp && s.port == port {
			return true
		}
	}
	return false
}
