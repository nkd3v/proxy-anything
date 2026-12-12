package main

import (
	"encoding/json"
	"io"
	"sync"
	"time"
)

// Events reports to the app as JSON lines.
type Events struct {
	mu  sync.Mutex
	out io.Writer

	pending chan flowEvent
}

type flowEvent struct {
	Type  string `json:"type"`
	App   string `json:"app"`
	Host  string `json:"host"`
	Port  uint16 `json:"port"`
	UDP   bool   `json:"udp"`
	Route Route  `json:"route"`
	Why   string `json:"why,omitempty"`
	Error string `json:"error,omitempty"`

	srcPort uint16
}

func newEvents(out io.Writer) *Events {
	ev := &Events{out: out, pending: make(chan flowEvent, 256)}
	go ev.nameFlows()
	return ev
}

func (ev *Events) Send(v any) {
	line, err := json.Marshal(v)
	if err != nil {
		return
	}
	ev.mu.Lock()
	defer ev.mu.Unlock()
	_, _ = ev.out.Write(append(line, '\n'))
}

// Flow queues a report. It never blocks traffic: under load, reports are dropped.
func (ev *Events) Flow(e *Engine, f Flow, route Route, why string, err error) {
	host := e.resolver.NameOf(f.Dst.Addr())
	if host == "" {
		host = f.Dst.Addr().String()
	}
	fe := flowEvent{Type: "flow", Host: host, Port: f.Dst.Port(), UDP: f.UDP, Route: route, Why: why, srcPort: f.Src.Port()}
	if err != nil {
		fe.Error = err.Error()
	}
	select {
	case ev.pending <- fe:
	default:
	}
}

// nameFlows looks up which app owns each flow, one system-wide scan per batch.
func (ev *Events) nameFlows() {
	for first := range ev.pending {
		batch := []flowEvent{first}
		for more := true; more && len(batch) < 64; {
			select {
			case fe := <-ev.pending:
				batch = append(batch, fe)
			default:
				more = false
			}
		}
		type key struct {
			udp  bool
			port uint16
		}
		pids := map[key]int32{}
		for _, s := range scanSockets(listPIDs()) {
			if !s.listening {
				pids[key{s.udp, s.port}] = s.pid
			}
		}
		for _, fe := range batch {
			if pid, ok := pids[key{fe.UDP, fe.srcPort}]; ok {
				fe.App = programName(pidPath(pid))
			}
			ev.Send(fe)
		}
		time.Sleep(400 * time.Millisecond)
	}
}
