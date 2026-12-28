// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"net/netip"
	"strings"
	"testing"

	"chimera.dev/platform"
)

var macServers = []macEndpoint{
	{netip.MustParseAddr("198.51.100.10"), 51820, "udp"},
	{netip.MustParseAddr("198.51.100.10"), 443, "tcp"},
	{netip.MustParseAddr("2001:db8::10"), 51820, "udp"},
}

func TestMacKillSwitchRules(t *testing.T) {
	r := macRules("utun4", macServers, false)
	lines := strings.Split(strings.TrimSpace(r), "\n")
	if lines[0] != "pass quick on lo0 all no state" || lines[len(lines)-1] != "block drop quick all" {
		t.Fatalf("rules begin or end wrong:\n%s", r)
	}
	for _, l := range lines {
		if !strings.Contains(l, " quick ") {
			t.Fatalf("a rule that later rules could overrule: %q", l)
		}
		// Outside the tunnel, only root may send to the server.
		if strings.HasPrefix(l, "pass out") && strings.Contains(l, " to 198.51.100.10") && !strings.HasSuffix(l, "user root no state") {
			t.Fatalf("open to every program: %q", l)
		}
	}
	at := func(s string) int { return strings.Index(r, s) }
	if at("block drop out quick on utun4 inet from any to 198.51.100.10") > at("pass quick on utun4 inet all") || at("block drop out quick on utun4 inet6 from any to 2001:db8::10") < 0 {
		t.Fatal("the tunnel could carry its own packets")
	}
	if strings.Count(r, "block drop out quick on utun4 inet from") != 1 {
		t.Fatal("one address, two rules")
	}
	if strings.Contains(r, "utun4 inet6 all") || !strings.Contains(macRules("utun4", macServers, true), "pass quick on utun4 inet6 all no state") {
		t.Fatal("IPv6 passes only when the tunnel carries it")
	}
	if !macRulesStand("pass quick on lo0 all no state\nblock drop quick all\n") || macRulesStand("") || macRulesStand("pass quick all") {
		t.Fatal("kill switch state misread")
	}
}

func TestMacMainRules(t *testing.T) {
	apple := "No ALTQ support in kernel\nALTQ related functions disabled\nscrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\n"
	if err := macMainRules(apple); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "pass out quick all\n" + apple, "anchor \"other\" all\n" + apple, "anchor \"com.apple/*\" on en0 all", "block drop all"} {
		if macMainRules(bad) == nil {
			t.Fatalf("accepted:\n%s", bad)
		}
	}
	if got := macToken("pf enabled\nToken : 2804743967811555556\n"); got != "2804743967811555556" {
		t.Fatal(got)
	}
	if macToken("pf enabled\n") != "" || macToken("Token : -X; rm\n") != "" {
		t.Fatal("made up a token")
	}
}

func TestMacDNS(t *testing.T) {
	s := []netip.Addr{netip.MustParseAddr("10.203.71.1"), netip.MustParseAddr("1.1.1.1")}
	c := macDNSCommands(s)
	if !strings.Contains(c, "d.add ServerAddresses * 10.203.71.1 1.1.1.1\nd.add SupplementalMatchDomains * \"\"\nset State:/Network/Service/chimera/DNS\n") {
		t.Fatal(c)
	}
	shown := "<dictionary> {\n  ServerAddresses : <array> {\n    0 : 10.203.71.1\n    1 : 1.1.1.1\n  }\n}\n"
	if !macDNSStands(shown, s) || macDNSStands("  No such key\n", s) || macDNSStands(shown, append(s, netip.MustParseAddr("9.9.9.9"))) {
		t.Fatal("DNS state misread")
	}
}

func TestMacPins(t *testing.T) {
	router := platform.MacVia{Router: netip.MustParseAddr("192.168.64.1"), Interface: "en0"}
	pins := macPins(macServers, macNetwork{v4: router}, nil)
	if len(pins) != 1 || pins[macServers[0].addr] != router {
		t.Fatal(pins)
	}
	if p := macPins(macServers, macNetwork{v4: router}, []netip.Prefix{netip.MustParsePrefix("198.51.100.1/24")}); len(p) != 0 {
		t.Fatalf("a neighbour on the local network got a pin: %v", p)
	}
	if p := macPins(macServers, macNetwork{}, nil); len(p) != 0 {
		t.Fatalf("pins without a network: %v", p)
	}
	// The network changed, came back, or is as it was.
	a, other := macServers[0].addr, platform.MacVia{Router: netip.MustParseAddr("10.0.0.1"), Interface: "en1"}
	set := map[netip.Addr]platform.MacVia{a: router}
	for _, c := range []struct {
		hosts, want map[netip.Addr]platform.MacVia
		drop, add   int
	}{{set, set, 0, 0}, {nil, set, 1, 1}, {set, map[netip.Addr]platform.MacVia{a: other}, 1, 1}, {nil, nil, 1, 0}} {
		if drop, add := (macNetwork{hosts: c.hosts}).macPinChange(set, c.want); len(drop) != c.drop || len(add) != c.add {
			t.Fatalf("%v: drop %v, add %v", c, drop, add)
		}
	}
	h := macHalves(false)
	if lost := (macNetwork{halves: map[netip.Prefix]string{h[0]: "utun4", h[1]: "utun9"}}).lostHalves(h, "utun4"); len(lost) != 1 || lost[0] != h[1] {
		t.Fatal(lost)
	}
	if len(macHalves(false)) != 2 || len(macHalves(true)) != 4 {
		t.Fatal("half-internet routes")
	}
}
