// SPDX-License-Identifier: Apache-2.0

package netguard

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func valid() Config {
	return Config{Tunnel: "chimera0", TransportUID: 997, RouteIPv4: true, Endpoints: []Endpoint{{IP: "203.0.113.10", Protocol: "tcp", Port: 443, Uplink: "eth0"}, {IP: "2001:db8::a", Protocol: "udp", Port: 443, Uplink: "eth0"}}, DNS: []string{"10.9.0.1"}}
}
func TestRenderFailClosedIPv4IPv6DNS(t *testing.T) {
	c := valid()
	rules, err := c.RenderNft()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"table inet", "hook output priority -50; policy drop", "oifname \"lo\" accept", "oifname \"chimera0\" accept", "ip daddr 203.0.113.10 tcp dport 443 accept",
		"meta skuid 997", "ip6 daddr 2001:db8::a udp dport 443 accept"} {
		if !strings.Contains(rules, s) {
			t.Fatalf("missing %q in %s", s, rules)
		}
	}
	for _, s := range []string{"0.0.0.0/0", "::/0", "udp dport 53 accept", "oifname \"eth0\" accept"} {
		if strings.Contains(rules, s) {
			t.Fatalf("unsafe broad allowance %q", s)
		}
	}
}
func TestRejectInvalidPolicies(t *testing.T) {
	cases := []func(*Config){
		func(c *Config) { c.Tunnel = `bad" inject` },
		func(c *Config) { c.Endpoints[0].IP = "1.2.3.4; drop table" },
		func(c *Config) { c.Endpoints[0].IP = "127.0.0.1" },
		func(c *Config) { c.Endpoints[0].IP = "::ffff:203.0.113.10" },
		func(c *Config) { c.Endpoints[0].Protocol = "all" },
		func(c *Config) { c.Endpoints[0].Port = 0 },
		func(c *Config) { c.Endpoints[0].Uplink = "chimera0" },
		func(c *Config) { c.Endpoints = append(c.Endpoints, c.Endpoints[0]) },
		func(c *Config) { c.DNS = []string{"8.8.8.8", "8.8.8.8"} },
		func(c *Config) { c.DNS = []string{"2001:db8::53"} },
		func(c *Config) { c.RouteIPv4 = false },
		func(c *Config) { c.Endpoints = nil },
		func(c *Config) { c.TransportUID = -1 },
	}
	for i, change := range cases {
		c := valid()
		change(&c)
		if e := c.Validate(); e == nil {
			t.Errorf("case %d unexpectedly valid", i)
		}
	}
}

type fakeRunner struct {
	guard      bool
	calls      []string
	failPrefix string
}

func (f *fakeRunner) Run(_ context.Context, in []byte, bin string, args ...string) ([]byte, error) {
	line := bin + " " + strings.Join(args, " ")
	f.calls = append(f.calls, line)
	if f.failPrefix != "" && strings.HasPrefix(line, f.failPrefix) {
		return nil, errors.New("injected error")
	}
	switch {
	case line == "nft list table inet "+Table:
		if f.guard {
			return []byte("table inet chimera_guard {}"), nil
		}
		return nil, fmt.Errorf("Error: No such file or directory")
	case line == "nft -j list table inet "+Table:
		if !f.guard {
			return nil, errors.New("not found")
		}
		return []byte(v11176MockPolicyJSON(valid())), nil
	case line == "nft -f -":
		if !strings.Contains(string(in), "policy drop") {
			return nil, errors.New("unsafe nft rules")
		}
		f.guard = true
		return nil, nil
	case strings.HasPrefix(line, "ip -4 rule show") || strings.HasPrefix(line, "ip -6 rule show"):
		return []byte("0: from all lookup local\n32766: from all lookup main\n"), nil
	case line == "resolvectl dns chimera0":
		return []byte("Link 7 (chimera0): 10.9.0.1\n"), nil
	case line == "resolvectl domain chimera0":
		return []byte("Link 7 (chimera0): ~.\n"), nil
	case line == "resolvectl default-route chimera0":
		return []byte("Link 7 (chimera0): yes\n"), nil
	case strings.Contains(line, "route show table"):
		return []byte(""), nil
	}
	return nil, nil
}
func TestGuardInstalledBeforeRoutesAndDNS(t *testing.T) {
	f := &fakeRunner{}
	o := Operations{R: f}
	c := valid()
	if e := o.Routes(c); e == nil {
		t.Fatal("routing was accepted without firewall")
	}
	if e := o.DNS(c); e == nil {
		t.Fatal("DNS was accepted without firewall")
	}
	f.calls = nil
	if e := o.InstallGuard(c); e != nil {
		t.Fatal(e)
	}
	if e := o.Routes(c); e != nil {
		t.Fatal(e)
	}
	if e := o.DNS(c); e != nil {
		t.Fatal(e)
	}
	if f.calls[0] != "nft list table inet "+Table || f.calls[1] != "nft -f -" {
		t.Fatal(f.calls)
	}
	checkOrder := func(needle string) int {
		for i, s := range f.calls {
			if strings.Contains(s, needle) {
				return i
			}
		}
		return -1
	}
	if !(checkOrder("nft -f -") < checkOrder("ip -4 route add") && checkOrder("ip -4 route add") < checkOrder("ip -4 rule add pref 11810") && checkOrder("ip -4 rule add pref 11810") < checkOrder("resolvectl dns")) {
		t.Fatalf("wrong ordering: %v", f.calls)
	}
	if e := o.InstallGuard(c); e == nil {
		t.Fatal("overwrote existing firewall")
	}
}
func TestFailedRoutingLeavesFirewallActive(t *testing.T) {
	f := &fakeRunner{failPrefix: "ip -4 route add"}
	o := Operations{R: f}
	c := valid()
	if e := o.InstallGuard(c); e != nil {
		t.Fatal(e)
	}
	if e := o.Routes(c); e == nil {
		t.Fatal("expected injected failure")
	}
	if !f.guard {
		t.Fatal("lost guard after failed routing")
	}
	for _, call := range f.calls {
		if strings.Contains(call, "delete table") {
			t.Fatal("removed firewall after failed routing")
		}
	}
}
