// SPDX-License-Identifier: Apache-2.0

package wfpguard

import (
	"net/netip"
	"testing"
)

func TestConfigValidate(t *testing.T) {
	ok := Config{TunnelLUID: 7, Program: `C:\Program Files\Chimera\chimera.exe`,
		Endpoints: []Endpoint{{IP: netip.MustParseAddr("203.0.113.7"), Port: 51820, Protocol: "udp"}}}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	ok.Endpoints = append(ok.Endpoints, Endpoint{IP: netip.MustParseAddr("2001:db8::1"), Port: 443, Protocol: "tcp"})
	for len(ok.Endpoints) < MaxEndpoints {
		ok.Endpoints = append(ok.Endpoints, ok.Endpoints[0])
	}
	if err := ok.Validate(); err != nil {
		t.Fatal("a server with several addresses:", err)
	}
	bad := []func(*Config){
		func(c *Config) { c.TunnelLUID = 0 },
		func(c *Config) { c.Program = "" },
		func(c *Config) { c.Endpoints = nil },
		func(c *Config) { c.Endpoints = append(c.Endpoints, c.Endpoints[0]) },
		func(c *Config) {
			c.Endpoints = []Endpoint{{IP: netip.MustParseAddr("fe80::1"), Port: 1, Protocol: "udp"}}
		},
		func(c *Config) {
			c.Endpoints = []Endpoint{{IP: netip.MustParseAddr("0.0.0.0"), Port: 1, Protocol: "udp"}}
		},
		func(c *Config) {
			c.Endpoints = []Endpoint{{IP: netip.MustParseAddr("203.0.113.7"), Port: 0, Protocol: "udp"}}
		},
		func(c *Config) {
			c.Endpoints = []Endpoint{{IP: netip.MustParseAddr("203.0.113.7"), Port: 1, Protocol: "icmp"}}
		},
	}
	for i, mutate := range bad {
		c := ok
		mutate(&c)
		if c.Validate() == nil {
			t.Fatalf("case %d accepted", i)
		}
	}
}
