package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Addressed by IP so that resolving never depends on resolving.
var dohServers = []string{"https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query", "https://9.9.9.9/dns-query"}

var dnsPort uint16 = 53 // of the physical network's resolvers; tests change it

// Resolver answers the queries caught by the tunnel.
type Resolver struct {
	servers []string
	client  *http.Client
	trans   *http.Transport

	mu    sync.Mutex
	names map[netip.Addr]string
}

func newResolver(dial dialFunc) *Resolver {
	t := &http.Transport{
		DialContext:       dial, // through the proxy
		ForceAttemptHTTP2: true,
		IdleConnTimeout:   90 * time.Second,
		HTTP2:             &http.HTTP2Config{SendPingTimeout: 10 * time.Second, PingTimeout: 3 * time.Second},
	}
	return &Resolver{servers: dohServers, trans: t, client: &http.Client{Transport: t}, names: map[netip.Addr]string{}}
}

func (r *Resolver) Reset() { r.trans.CloseIdleConnections() }

// NameOf returns the host name that most recently resolved to a.
func (r *Resolver) NameOf(a netip.Addr) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.names[a]
}

func (r *Resolver) remember(msg []byte) {
	var p dnsmessage.Parser
	if _, err := p.Start(msg); err != nil {
		return
	}
	q, err := p.Question()
	if err != nil || p.SkipAllQuestions() != nil {
		return
	}
	name := strings.TrimSuffix(strings.ToLower(q.Name.String()), ".")
	for {
		h, err := p.AnswerHeader()
		if err != nil {
			return
		}
		var a netip.Addr
		switch h.Type {
		case dnsmessage.TypeA:
			rr, err := p.AResource()
			if err != nil {
				return
			}
			a = netip.AddrFrom4(rr.A)
		case dnsmessage.TypeAAAA:
			rr, err := p.AAAAResource()
			if err != nil {
				return
			}
			a = netip.AddrFrom16(rr.AAAA)
		default:
			if p.SkipAnswer() != nil {
				return
			}
			continue
		}
		r.mu.Lock()
		if len(r.names) >= 20000 {
			clear(r.names)
		}
		r.names[a] = name
		r.mu.Unlock()
	}
}

// dohQuery resolves through the proxy.
func (r *Resolver) dohQuery(ctx context.Context, query []byte) ([]byte, error) {
	var errs []error
	for _, server := range r.servers {
		answer, err := r.post(ctx, server, query)
		if err == nil {
			return answer, nil
		}
		errs = append(errs, err)
		if errors.Is(err, errProxyUnreachable) || ctx.Err() != nil {
			break
		}
	}
	return nil, errors.Join(errs...)
}

func (r *Resolver) post(ctx context.Context, server string, query []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	// ID 0 as RFC 8484 advises; the caller restores the real one.
	body := bytes.Clone(query)
	body[0], body[1] = 0, 0
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, server, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, 65535))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK || len(answer) < 12 {
		return nil, fmt.Errorf("%s answered %s", server, resp.Status)
	}
	copy(answer[:2], query[:2])
	return answer, nil
}

// directQuery asks the physical network's own resolvers.
func directQuery(ctx context.Context, dial dialFunc, servers []netip.Addr, query []byte) ([]byte, error) {
	err := errors.New("the network has no DNS server")
	for _, s := range servers {
		var answer []byte
		if answer, err = udpQuery(ctx, dial, netip.AddrPortFrom(s, dnsPort), query); err == nil {
			return answer, nil
		}
	}
	return nil, err
}

func udpQuery(ctx context.Context, dial dialFunc, server netip.AddrPort, query []byte) ([]byte, error) {
	conn, err := dial(ctx, "udp", server.String())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		if n >= 12 && buf[0] == query[0] && buf[1] == query[1] {
			return buf[:n], nil
		}
	}
}

// emptyReply answers with no records: NOERROR to say "no such record type",
// SERVFAIL to say "try again".
func emptyReply(query []byte, code dnsmessage.RCode) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(query)
	if err != nil {
		return nil
	}
	qs, err := p.AllQuestions()
	if err != nil {
		return nil
	}
	m := dnsmessage.Message{Questions: qs, Header: dnsmessage.Header{
		ID: h.ID, Response: true, RecursionDesired: h.RecursionDesired, RecursionAvailable: true, RCode: code}}
	out, _ := m.Pack()
	return out
}

func question(query []byte) (dnsmessage.Question, error) {
	var p dnsmessage.Parser
	h, err := p.Start(query)
	if err != nil {
		return dnsmessage.Question{}, err
	}
	if h.Response {
		return dnsmessage.Question{}, errors.New("not a query")
	}
	return p.Question()
}

// truncate makes an oversized UDP answer ask the client to retry over TCP.
func truncate(query, answer []byte) []byte {
	limit := 512
	var p dnsmessage.Parser
	if _, err := p.Start(query); err == nil &&
		p.SkipAllQuestions() == nil && p.SkipAllAnswers() == nil && p.SkipAllAuthorities() == nil {
		for {
			h, err := p.AdditionalHeader()
			if err != nil {
				break
			}
			if h.Type == dnsmessage.TypeOPT {
				limit = max(limit, int(h.Class)) // EDNS payload size
			}
			if p.SkipAdditional() != nil {
				break
			}
		}
	}
	limit = min(limit, tunMTU-48)
	if len(answer) <= limit {
		return answer
	}
	out := emptyReply(query, dnsmessage.RCodeSuccess)
	if out != nil {
		out[2] |= 0x02 // TC
	}
	return out
}

// serveDNSStream speaks length-prefixed DNS over TCP.
func serveDNSStream(conn net.Conn, resolve func([]byte) []byte) {
	defer conn.Close()
	for {
		conn.SetDeadline(time.Now().Add(30 * time.Second))
		var l [2]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return
		}
		query := make([]byte, binary.BigEndian.Uint16(l[:]))
		if _, err := io.ReadFull(conn, query); err != nil {
			return
		}
		answer := resolve(query)
		if answer == nil {
			return
		}
		if _, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(answer))), answer...)); err != nil {
			return
		}
	}
}
