package collector

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/andrebrait/pfsense-unifi-agent/internal/config"
	"github.com/andrebrait/pfsense-unifi-agent/internal/models"
)

const pfStates = `vtnet1 tcp 203.0.113.5:24134 (192.168.10.21:50000) -> 198.51.100.7:443       ESTABLISHED:ESTABLISHED
   [4172503367 + 267264] wscale 10  [3117581318 + 72704] wscale 8
   age 00:01:02, expires in 23:59:20, 10:12 pkts, 1000:5000 bytes, anchor 2, rule 104, allow-opts
   id: 0000000000000001 creatorid: 5d4d6b8f
vtnet2.10 tcp 198.51.100.7:443 <- 192.168.10.21:50000       ESTABLISHED:ESTABLISHED
   [3117581318 + 72704] wscale 8  [4172503367 + 267264] wscale 10
   age 00:01:02, expires in 23:59:20, 10:12 pkts, 1000:5000 bytes, anchor 1, rule 133
   id: 0000000000000002 creatorid: 5d4d6b8f
vtnet2.10 tcp 192.168.20.8:445 <- 192.168.10.21:50001       ESTABLISHED:ESTABLISHED
   age 00:01:02, expires in 23:59:20, 10:12 pkts, 70:900 bytes, rule 133
   id: 0000000000000003 creatorid: 5d4d6b8f
vtnet2.20 tcp 192.168.10.21:50001 -> 192.168.20.8:445       ESTABLISHED:ESTABLISHED
   age 00:01:02, expires in 23:59:20, 10:12 pkts, 70:900 bytes, rule 102
   id: 0000000000000004 creatorid: 5d4d6b8f
vtnet1 tcp 192.168.20.8:25565 (203.0.113.5:25565) <- 198.51.100.9:45702       ESTABLISHED:ESTABLISHED
   age 00:01:02, expires in 23:59:20, 10:12 pkts, 30:400 bytes, rule 131
   id: 0000000000000005 creatorid: 5d4d6b8f
vtnet2.20 tcp 198.51.100.9:45702 -> 192.168.20.8:25565       ESTABLISHED:ESTABLISHED
   age 00:01:02, expires in 23:59:20, 10:12 pkts, 30:400 bytes, rule 102
   id: 0000000000000006 creatorid: 5d4d6b8f
vtnet2.10 ipv6-icmp ff02::1[135] <- 2001:db8::21[8]       NO_TRAFFIC:SINGLE
   age 00:00:02, expires in 00:00:20, 1:0 pkts, 72:0 bytes, rule 7
vtnet2.10 igmp 224.0.0.22 <- 192.168.10.21       NO_TRAFFIC:SINGLE
   age 00:00:02, expires in 00:00:20, 1:0 pkts, 40:0 bytes, rule 7
vtnet2.10 tcp 198.51.100.7:443 <- 192.168.10.99:1       ESTABLISHED:ESTABLISHED
`

const pcMAC, nasMAC = "02:00:00:00:10:21", "02:00:00:00:20:08"

var neighbors = map[string]string{"192.168.10.21": pcMAC, "2001:db8::21": pcMAC, "192.168.20.8": nasMAC}

func TestParsePfStates(t *testing.T) {
	s := ParsePfStates(pfStates)
	if len(s) != 8 { // the last one has no counters
		t.Fatalf("got %d states: %+v", len(s), s)
	}
	if want := (PfState{Key: "0000000000000002/5d4d6b8f", Client: "192.168.10.21", Inbound: true, FwdBytes: 1000, RevBytes: 5000}); s[1] != want {
		t.Errorf("got %+v, want %+v", s[1], want)
	}
	if s[6].Client != "2001:db8::21" || s[7].Client != "192.168.10.21" || s[7].Key != "vtnet2.10 igmp 224.0.0.22 <- 192.168.10.21" {
		t.Errorf("addresses without a plain port: %+v %+v", s[6], s[7])
	}
	if got := ParsePfStates("No ALTQ support in kernel\n\n"); len(got) != 0 {
		t.Errorf("noise parsed as states: %+v", got)
	}
}

func TestTrafficCountsEachClientOnce(t *testing.T) {
	c := NewTrafficCounter()
	c.Update(nil, neighbors) // baseline: no connection yet
	c.Update(ParsePfStates(pfStates), neighbors)
	got := c.Totals()
	if want := (ClientBytes{Rx: 5000 + 900, Tx: 1000 + 70 + 72 + 40}); got[pcMAC] != want {
		t.Errorf("pc: got %+v, want %+v", got[pcMAC], want)
	}
	if want := (ClientBytes{Rx: 70 + 30, Tx: 900 + 400}); got[nasMAC] != want {
		t.Errorf("nas: got %+v, want %+v", got[nasMAC], want)
	}
	if len(got) != 2 {
		t.Errorf("counted someone who is not a neighbor: %+v", got)
	}
}

func TestTrafficTotalsOnlyGrow(t *testing.T) {
	st := func(key string, fwd, rev uint64) PfState {
		return PfState{Key: key, Client: "192.168.10.21", Inbound: true, FwdBytes: fwd, RevBytes: rev}
	}
	c := NewTrafficCounter()
	steps := []struct {
		name   string
		states []PfState
		want   ClientBytes
	}{
		{"older than the agent: baseline only", []PfState{st("a", 1000, 9000)}, ClientBytes{}},
		{"only the difference counts", []PfState{st("a", 1010, 9100)}, ClientBytes{Rx: 100, Tx: 10}},
		{"a new connection counts from its start", []PfState{st("a", 1010, 9100), st("b", 5, 50)}, ClientBytes{Rx: 150, Tx: 15}},
		{"closed connections take nothing away", nil, ClientBytes{Rx: 150, Tx: 15}},
		{"a reused key starts over", []PfState{st("b", 1, 2)}, ClientBytes{Rx: 152, Tx: 16}},
		{"smaller counters are a new connection", []PfState{st("b", 0, 1)}, ClientBytes{Rx: 153, Tx: 16}},
	}
	for _, s := range steps {
		c.Update(s.states, neighbors)
		if got := c.Totals()[pcMAC]; got != s.want {
			t.Errorf("%s: got %+v, want %+v", s.name, got, s.want)
		}
	}
	// Bytes carried while a client was missing from the ARP table are not credited later as one burst.
	c.Update([]PfState{st("b", 0, 500)}, nil)
	c.Update([]PfState{st("b", 0, 510)}, neighbors)
	if got, want := c.Totals()[pcMAC], (ClientBytes{Rx: 163, Tx: 16}); got != want {
		t.Errorf("after an ARP gap: got %+v, want %+v", got, want)
	}
}

func TestClientTrafficInPayload(t *testing.T) {
	cfg := &config.Config{InformURL: "http://192.0.2.1:8080/inform", IP: "192.168.10.1", PrimaryLanIf: "vtnet2",
		Ports: []config.PortMapping{{PortIdx: 5, Device: "vtnet1", Role: "wan"}, {PortIdx: 6, Device: "vtnet2", Role: "lan"}}}
	cfg.ApplyDefaults()
	spec, err := models.Lookup(cfg.Model)
	if err != nil {
		t.Fatal(err)
	}
	entry := func(traffic map[string]ClientBytes) map[string]any {
		snap := &Snapshot{Now: time.Unix(1700000000, 0), ClientTraffic: traffic,
			Ifaces: map[string]*IfInfo{
				"vtnet1": {Name: "vtnet1", MAC: "02:00:00:00:00:01", Up: true, IP: "203.0.113.5"},
				"vtnet2": {Name: "vtnet2", MAC: "02:00:00:00:00:02", Up: true}},
			ARP: []ARPEntry{{IP: "192.168.10.21", MAC: "02:00:00:00:10:21", Iface: "vtnet2"}}}
		p, _, err := BuildPayload(cfg, spec, snap)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(p)
		var d struct {
			Ports []struct {
				Idx  int              `json:"port_idx"`
				MACs []map[string]any `json:"mac_table"`
			} `json:"port_table"`
		}
		if err := json.Unmarshal(b, &d); err != nil {
			t.Fatal(err)
		}
		for _, port := range d.Ports {
			if port.Idx == 6 && len(port.MACs) == 1 {
				return port.MACs[0]
			}
		}
		t.Fatal("client missing from the LAN port")
		return nil
	}
	if e := entry(map[string]ClientBytes{pcMAC: {Rx: 7, Tx: 3}}); e["rx_bytes"] != 7.0 || e["tx_bytes"] != 3.0 {
		t.Errorf("totals missing: %+v", e)
	}
	if e := entry(map[string]ClientBytes{}); e["rx_bytes"] != 0.0 {
		t.Errorf("a silent client must report zero: %+v", e)
	}
	if e := entry(nil); e["rx_bytes"] != nil {
		t.Errorf("counters sent while client_traffic is off: %+v", e)
	}
}
