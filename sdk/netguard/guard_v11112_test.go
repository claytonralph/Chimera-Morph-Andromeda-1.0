// SPDX-License-Identifier: Apache-2.0

package netguard

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// An IPv4-only kernel can return EAFNOSUPPORT on even a read-only `ip -6`
// invocation. Exercise the actual route lifecycle, rather than just parsing.
type v11112NoIPv6Runner struct {
	v11110GuardRunner
	ipv6Calls int
}

func (r *v11112NoIPv6Runner) Run(ctx context.Context, input []byte, cmd string, args ...string) ([]byte, error) {
	if cmd == "ip" && len(args) > 0 && args[0] == "-6" {
		r.ipv6Calls++
		return []byte("Address family not supported by protocol"), errors.New("exit status 2")
	}
	return r.v11110GuardRunner.Run(ctx, input, cmd, args...)
}

func TestV11112IPv4OnlyRouteLifecycleWithoutIPv6Kernel(t *testing.T) {
	c := valid()
	c.Endpoints = c.Endpoints[:1]
	c.RouteIPv6 = false
	r := &v11112NoIPv6Runner{v11110GuardRunner: v11110GuardRunner{ip: &v11110IPRunner{}}}
	o := Operations{R: r}
	if err := o.Routes(c); err != nil {
		t.Fatalf("IPv4-only activate: %v", err)
	}
	if err := o.ClearRoutes(c); err != nil {
		t.Fatalf("IPv4-only down/reset-routing: %v", err)
	}
	if r.ip.routes || r.ip.bypass || r.ip.tunnelRule {
		t.Fatal("IPv4 routing state survived cleanup")
	}
	if err := o.ClearRoutes(c); err != nil {
		t.Fatalf("IPv4-only idempotent cleanup: %v", err)
	}
	if err := o.Routes(c); err != nil {
		t.Fatalf("IPv4-only reactivation: %v", err)
	}
	if r.ipv6Calls != 0 {
		t.Fatalf("sent %d IPv6 commands on IPv4-only policy", r.ipv6Calls)
	}
	for _, call := range r.ip.calls {
		if strings.HasPrefix(call, "ip -6") {
			t.Fatalf("IPv6 call in IPv4-only policy: %s", call)
		}
	}
}

func TestV11112IPv6EndpointsMustStillValidateIPv6(t *testing.T) {
	// RouteIPv6=false does not mean IPv6 is unused: an IPv6 endpoint
	// requires a protected transport bypass entry on that family.
	c := valid()
	c.RouteIPv6 = false
	r := &v11112NoIPv6Runner{v11110GuardRunner: v11110GuardRunner{ip: &v11110IPRunner{}, config: &c}}
	o := Operations{R: r}
	if err := o.Routes(c); err == nil {
		t.Fatal("IPv6 endpoint silently skipped on unsupported kernel")
	}
	if r.ipv6Calls == 0 {
		t.Fatal("IPv6 endpoint failed to trigger IPv6 rules check")
	}
}

func TestV11112IPv6RoutingMustStillValidateIPv6(t *testing.T) {
	c := valid()
	c.Endpoints = c.Endpoints[:1]
	c.RouteIPv6 = true
	r := &v11112NoIPv6Runner{v11110GuardRunner: v11110GuardRunner{ip: &v11110IPRunner{}}}
	o := Operations{R: r}
	if err := o.Routes(c); err == nil {
		t.Fatal("IPv6 routing silently skipped on unsupported kernel")
	}
	if r.ipv6Calls == 0 {
		t.Fatal("IPv6 routing failed to trigger IPv6 checks")
	}
}
