// SPDX-License-Identifier: Apache-2.0

package netguard

import (
	"strings"
	"testing"
)

func r20Config() Config {
	c := valid()
	c.Endpoints = c.Endpoints[:1]
	c.FullTunnel = true
	c.DNSMode = "static"
	return c
}
func TestR20FullTunnelFirewall(t *testing.T) {
	c := r20Config()
	rules, err := c.RenderNft()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"policy drop", `oifname "chimera0" meta nfproto ipv4 accept`, `meta skuid 997`, `oifname "lo" accept`} {
		if !strings.Contains(rules, want) {
			t.Fatal("missing ", want)
		}
	}
	for _, bad := range []string{"ip6 ", `oifname "chimera0" accept`, "nd-router", "udp dport 53 accept"} {
		if strings.Contains(rules, bad) {
			t.Fatal("unexpected allowance ", bad)
		}
	}
	if err := verifyLivePolicyJSON([]byte(v11176MockPolicyJSON(c)), c); err != nil {
		t.Fatal(err)
	}
	if err := verifyLivePolicyJSON([]byte(strings.Replace(v11176MockPolicyJSON(c), `"right":"ipv4"`, `"right":"ipv6"`, 1)), c); err == nil {
		t.Fatal("accepted wrong family")
	}
}
func TestR20FullTunnelPolicyRefusals(t *testing.T) {
	for i, mutate := range []func(*Config){func(c *Config) { c.RouteIPv6 = true }, func(c *Config) { c.RouteIPv4 = false }, func(c *Config) { c.AllowDHCP = true }, func(c *Config) { c.DNS = nil }, func(c *Config) { c.DNS = []string{c.Endpoints[0].IP} }, func(c *Config) { c.Endpoints[0].IP = "2001:db8::1" }, func(c *Config) { c.FullTunnel = false }, func(c *Config) { c.DNSMode = "other" }} {
		c := r20Config()
		mutate(&c)
		if c.Validate() == nil {
			t.Fatalf("accepted invalid policy %d", i)
		}
	}
}
func TestR20StaticDNSDoesNotMutateResolver(t *testing.T) {
	c := r20Config()
	r := &v11176Runner{fakeRunner: fakeRunner{guard: true}, jsonText: v11176MockPolicyJSON(c)}
	o := Operations{R: r}
	if err := o.Routes(c); err != nil {
		t.Fatal(err)
	}
	if err := o.DNS(c); err != nil {
		t.Fatal(err)
	}
	if err := o.RevertDNS(c); err != nil {
		t.Fatal(err)
	}
	for _, call := range r.calls {
		if strings.HasPrefix(call, "resolvectl ") {
			t.Fatal("modified static resolver")
		}
	}
	r.jsonText = v11176MockPolicyJSON(valid())
	if o.DNS(c) == nil {
		t.Fatal("accepted unverified guard")
	}
}
