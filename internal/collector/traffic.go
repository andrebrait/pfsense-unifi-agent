package collector

import (
	"net"
	"strings"
)

// ClientBytes is what a LAN client has sent and received through the firewall, seen from the client:
// Rx is its download, Tx its upload.
type ClientBytes struct {
	Rx uint64
	Tx uint64
}

// PfState is one entry of pf's state table, reduced to what per-client accounting needs.
type PfState struct {
	Key      string // state id and creator id, or the state's own description when pfctl prints no id
	Client   string // address of the endpoint on the state's own interface
	Inbound  bool   // the client opened the connection
	FwdBytes uint64 // from the side that opened the connection
	RevBytes uint64 // back to it
}

// ParsePfStates reads `pfctl -ss -vv`. A state starts on an unindented line, and its counters follow on indented ones:
//
//	vtnet2.10 tcp 198.51.100.7:443 <- 192.168.10.21:50000       ESTABLISHED:ESTABLISHED
//	   [3117581318 + 72704] wscale 8  [4172503367 + 267264] wscale 10
//	   age 00:01:02, expires in 23:59:20, 10:12 pkts, 1234:5678 bytes, rule 133
//	   id: 0a1b2c3d00000000 creatorid: 5d4d6b8f
//
// The endpoint right of the arrow is the one on the interface's own side: the source of a state coming in ("<-"), the
// destination of a state going out ("->"). A connection routed between two LANs has one state on each, so counting only
// that endpoint gives both clients their traffic once.
func ParsePfStates(out string) []PfState {
	var states []PfState
	var cur PfState
	counted := false
	flush := func() {
		if cur.Client != "" && counted {
			states = append(states, cur)
		}
		cur, counted = PfState{}, false
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if line[0] != ' ' && line[0] != '\t' {
			flush()
			f := strings.Fields(line)
			for i := 2; i+1 < len(f); i++ {
				if f[i] == "<-" || f[i] == "->" {
					cur.Client = pfHost(f[i+1])
					cur.Inbound = f[i] == "<-"
					cur.Key = strings.Join(f[:i+2], " ")
					break
				}
			}
			continue
		}
		if cur.Client == "" {
			continue
		}
		if f := strings.Fields(line); len(f) >= 4 && f[0] == "id:" && f[2] == "creatorid:" {
			cur.Key = f[1] + "/" + f[3]
			continue
		}
		for _, part := range strings.Split(line, ",") {
			f := strings.Fields(part)
			if len(f) != 2 || f[1] != "bytes" {
				continue
			}
			if fwd, rev, ok := strings.Cut(f[0], ":"); ok {
				cur.FwdBytes, cur.RevBytes = parseU64(fwd), parseU64(rev)
				counted = true
			}
		}
	}
	flush()
	return states
}

// pfHost strips the port from an address printed by pfctl: "192.0.2.1:443", "2001:db8::1[443]", or a bare address for
// protocols without ports. It returns "" for anything that is not an address.
func pfHost(s string) string {
	if i := strings.IndexByte(s, '['); i >= 0 {
		s = s[:i]
	} else if strings.Count(s, ":") == 1 {
		s = s[:strings.IndexByte(s, ':')]
	}
	if i := strings.IndexByte(s, '%'); i >= 0 {
		s = s[:i]
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return ""
	}
	return ip.String()
}

// TrafficCounter turns the per-connection counters of pf, which vanish with each connection, into growing totals per
// client. Totals start at zero with the agent.
type TrafficCounter struct {
	started bool
	prev    map[string][2]uint64    // state key -> bytes already counted
	totals  map[string]*ClientBytes // MAC -> totals
}

func NewTrafficCounter() *TrafficCounter {
	return &TrafficCounter{prev: make(map[string][2]uint64), totals: make(map[string]*ClientBytes)}
}

// Update adds what each state carried since the last call to the client it belongs to. macByIP holds the current
// neighbors; states of any other address are remembered but not counted.
func (t *TrafficCounter) Update(states []PfState, macByIP map[string]string) {
	seen := make(map[string][2]uint64, len(states))
	for _, s := range states {
		if _, dup := seen[s.Key]; dup {
			continue
		}
		seen[s.Key] = [2]uint64{s.FwdBytes, s.RevBytes}
		// States older than the agent only set the baseline: their bytes were not carried just now.
		if !t.started {
			continue
		}
		mac := macByIP[s.Client]
		if mac == "" {
			continue
		}
		fwd, rev := s.FwdBytes, s.RevBytes
		if p, ok := t.prev[s.Key]; ok && fwd >= p[0] && rev >= p[1] {
			fwd, rev = fwd-p[0], rev-p[1]
		}
		c := t.totals[mac]
		if c == nil {
			c = &ClientBytes{}
			t.totals[mac] = c
		}
		if s.Inbound {
			c.Tx, c.Rx = c.Tx+fwd, c.Rx+rev
		} else {
			c.Rx, c.Tx = c.Rx+fwd, c.Tx+rev
		}
	}
	t.prev = seen
	t.started = true
}

// Totals returns a copy of the totals, keyed by lowercase MAC.
func (t *TrafficCounter) Totals() map[string]ClientBytes {
	out := make(map[string]ClientBytes, len(t.totals))
	for mac, c := range t.totals {
		out[mac] = *c
	}
	return out
}
