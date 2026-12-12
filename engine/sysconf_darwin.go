package main

/*
#cgo CFLAGS: -fobjc-arc -mmacosx-version-min=13.0
#cgo LDFLAGS: -framework Foundation -framework SystemConfiguration -mmacosx-version-min=13.0
#include <stdlib.h>
#include "sysconf_darwin.h"
*/
import "C"

import (
	"encoding/json"
	"errors"
	"net/netip"
	"unsafe"
)

const dnsStoreKey = "State:/Network/Service/ProxyAnything/DNS"

func storeValue(key string) map[string]any {
	var ckey *C.char
	if key != "" {
		ckey = C.CString(key)
		defer C.free(unsafe.Pointer(ckey))
	}
	out := C.pa_sc_json(ckey)
	if out == nil {
		return nil
	}
	defer C.free(unsafe.Pointer(out))
	var m map[string]any
	_ = json.Unmarshal([]byte(C.GoString(out)), &m)
	return m
}

// SystemState is a snapshot of the macOS network settings the engine follows.
type SystemState struct {
	Proxy ProxySettings
	IF4   string // physical default interfaces, "" when offline
	IF6   string
	DNS   []netip.Addr // the primary network's own resolvers, never another VPN's
}

func readSystemState() SystemState {
	st := SystemState{Proxy: parseProxySettings(storeValue(""))}
	v4 := storeValue("State:/Network/Global/IPv4")
	v6 := storeValue("State:/Network/Global/IPv6")
	st.IF4, _ = v4["PrimaryInterface"].(string)
	st.IF6, _ = v6["PrimaryInterface"].(string)
	service, _ := v4["PrimaryService"].(string)
	if service == "" {
		service, _ = v6["PrimaryService"].(string)
	}
	if service != "" {
		// Manually configured servers replace the DHCP ones.
		for _, domain := range []string{"Setup:", "State:"} {
			dns := storeValue(domain + "/Network/Service/" + service + "/DNS")
			for _, s := range stringList(dns["ServerAddresses"]) {
				if a, err := netip.ParseAddr(s); err == nil {
					st.DNS = append(st.DNS, a)
				}
			}
			if len(st.DNS) > 0 {
				break
			}
		}
	}
	return st
}

func installDNS(server netip.Addr) error {
	k, s := C.CString(dnsStoreKey), C.CString(server.String())
	defer C.free(unsafe.Pointer(k))
	defer C.free(unsafe.Pointer(s))
	if C.pa_dns_install(k, s) == 0 {
		return errors.New("macOS refused the DNS configuration")
	}
	return nil
}

func removeDNS() {
	k := C.CString(dnsStoreKey)
	defer C.free(unsafe.Pointer(k))
	C.pa_dns_remove(k)
}

type sockInfo struct {
	pid       int32
	udp       bool
	listening bool
	port      uint16
	connected bool
	local     netip.Addr
	remote    netip.Addr
}

func listPIDs() []int32 {
	buf := make([]int32, 8192)
	n := int(C.pa_list_pids((*C.int)(unsafe.Pointer(&buf[0])), C.int(len(buf))))
	if n <= 0 {
		return nil
	}
	return buf[:min(n, len(buf))]
}

func pidPath(pid int32) string {
	var buf [4096]byte
	n := int(C.pa_pid_path(C.int(pid), (*C.char)(unsafe.Pointer(&buf[0])), C.int(len(buf))))
	if n <= 0 {
		return ""
	}
	return string(buf[:n])
}

func scanSockets(pids []int32) []sockInfo {
	if len(pids) == 0 {
		return nil
	}
	buf := make([]C.pa_sock, 16384)
	n := int(C.pa_scan_sockets((*C.int)(unsafe.Pointer(&pids[0])), C.int(len(pids)), &buf[0], C.int(len(buf))))
	out := make([]sockInfo, n)
	for i, s := range buf[:n] {
		out[i] = sockInfo{
			pid: int32(s.pid), udp: s.udp != 0, listening: s.listening != 0, port: uint16(s.port), connected: s.connected != 0,
			local:  netip.AddrFrom16(*(*[16]byte)(unsafe.Pointer(&s.local))).Unmap(),
			remote: netip.AddrFrom16(*(*[16]byte)(unsafe.Pointer(&s.remote))).Unmap(),
		}
	}
	return out
}
