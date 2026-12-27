// SPDX-License-Identifier: Apache-2.0

package netguard

import (
	"context"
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
	for i, mutate := range []func(*Config){func(c *Config) { c.RouteIPv4 = false }, func(c *Config) { c.AllowDHCP = true }, func(c *Config) { c.DNS = nil }, func(c *Config) { c.DNS = []string{c.Endpoints[0].IP} }, func(c *Config) { c.Endpoints[0].IP = "fe80::1" }, func(c *Config) { c.Endpoints[0].Uplink = "" }, func(c *Config) { c.FullTunnel = false }, func(c *Config) { c.DNSMode = "other" }} {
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

func ipv6Config() Config {
	c := r20Config()
	c.RouteIPv6 = true
	six := c.Endpoints[0]
	six.IP = "2001:db8::10"
	c.Endpoints = append(c.Endpoints, six)
	return c
}

func TestFullTunnelCarriesIPv6(t *testing.T) {
	c := ipv6Config()
	rules, err := c.RenderNft()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"policy drop", `oifname "chimera0" accept`, "nd-neighbor-solicit", "ip6 daddr 2001:db8::10"} {
		if !strings.Contains(rules, want) {
			t.Fatal("missing ", want)
		}
	}
	// Reachable over IPv6, but the profile does not carry it: still blocked.
	c.RouteIPv6 = false
	if rules, err = c.RenderNft(); err != nil || !strings.Contains(rules, `oifname "chimera0" meta nfproto ipv4 accept`) || strings.Contains(rules, `oifname "chimera0" accept`) {
		t.Fatal(err, rules)
	}
}

func TestEndpointWithoutANetworkHasRoutesButNoException(t *testing.T) {
	c := ipv6Config()
	c.Endpoints[1].Uplink = ""
	rules, err := c.RenderNft()
	if err != nil || strings.Contains(rules, "2001:db8::10") {
		t.Fatal(err, rules)
	}
	if err := verifyLivePolicyJSON([]byte(v11176MockPolicyJSON(c)), c); err != nil {
		t.Fatal(err)
	}
	r := &v11176Runner{fakeRunner: fakeRunner{guard: true}, jsonText: v11176MockPolicyJSON(c)}
	if err := (Operations{R: r}).Routes(c); err != nil {
		t.Fatal(err)
	}
	calls := strings.Join(r.calls, "\n")
	at := func(s string) int {
		i := strings.Index(calls, s)
		if i < 0 {
			t.Fatalf("missing %q in\n%s", s, calls)
		}
		return i
	}
	stop := at("ip -6 rule add pref 11805 to 2001:db8::10/128 unreachable")
	if at("ip -6 rule add pref 11800 to 2001:db8::10/128 lookup main") > stop || stop > at("ip -6 rule add pref 11810 lookup 11806") {
		t.Fatal("the server's address could go into the tunnel for a moment")
	}
}

func TestIPv6RulesAreRemovedExactly(t *testing.T) {
	c := ipv6Config()
	six := "0: from all lookup local\n11800:\tfrom all to 2001:db8::10 lookup main\n11805:\tfrom all to 2001:db8::10 unreachable\n11810:\tfrom all lookup 11806\n"
	four := "11800:\tfrom all to " + c.Endpoints[0].IP + " lookup main\n11810:\tfrom all lookup 11806\n"
	plan := func(six string) (string, error) {
		commands, err := Operations{R: rulesRunner{four, six}}.routeCleanupPlan(c)
		var b strings.Builder
		for _, x := range commands {
			b.WriteString(strings.Join(x, " ") + "\n")
		}
		return b.String(), err
	}
	got, err := plan(six)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"-6 rule del pref 11800 to 2001:db8::10/128 lookup main", "-6 rule del pref 11805 to 2001:db8::10/128 unreachable", "-6 rule del pref 11810", "-6 route del table 11806 default dev chimera0", "-4 rule del pref 11810"} {
		if !strings.Contains(got, want+"\n") {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	for _, foreign := range []string{"11805:\tfrom all to 2001:db8::99 unreachable\n", "11805:\tfrom all to 2001:db8::10 lookup main\n", "11805:\tfrom all to 2001:db8::10 unreachable\n"} {
		if _, err := plan(six + foreign); err == nil {
			t.Errorf("would remove rules although there is %q", foreign)
		}
	}
}

type rulesRunner struct{ four, six string }

func (r rulesRunner) Run(_ context.Context, _ []byte, _ string, args ...string) ([]byte, error) {
	if args[1] == "route" {
		return []byte("default dev chimera0 metric 1024 pref medium\n"), nil
	}
	if args[0] == "-6" {
		return []byte(r.six), nil
	}
	return []byte(r.four), nil
}
