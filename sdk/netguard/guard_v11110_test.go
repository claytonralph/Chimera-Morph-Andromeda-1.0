// SPDX-License-Identifier: Apache-2.0

package netguard

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

type v11110IPRunner struct {
	table          bool
	routes         bool
	bypass         bool
	tunnelRule     bool
	foreignRule    string
	calls          []string
	unknownFailure bool
}

func (r *v11110IPRunner) Run(_ context.Context, _ []byte, cmd string, args ...string) ([]byte, error) {
	line := cmd + " " + strings.Join(args, " ")
	r.calls = append(r.calls, line)
	if cmd != "ip" {
		return nil, errors.New("unexpected command: " + line)
	}
	if strings.Contains(line, "route show table 11806") {
		if r.unknownFailure {
			return nil, errors.New("permission denied")
		}
		if !r.table {
			return []byte("Error: ipv4: FIB table does not exist.\n"), fmt.Errorf("exit status 2: FIB table does not exist")
		}
		if r.routes {
			return []byte("default dev chimera0 scope link\n"), nil
		}
		return nil, nil
	}
	if strings.Contains(line, "rule show") {
		var out = "0: from all lookup local\n32766: from all lookup main\n"
		if r.bypass && strings.Contains(line, "-4") {
			out += "11800: from all to 203.0.113.10 lookup main\n"
		}
		if r.tunnelRule && strings.Contains(line, "-4") {
			out += "11810: from all lookup 11806\n"
		}
		if r.foreignRule != "" && strings.Contains(line, "-4") {
			out += r.foreignRule + "\n"
		}
		return []byte(out), nil
	}
	switch {
	case strings.Contains(line, "route add table 11806"):
		r.table = true
		r.routes = true
	case strings.Contains(line, "route del table 11806"):
		r.routes = false
	case strings.Contains(line, "rule add pref 11800"):
		r.bypass = true
	case strings.Contains(line, "rule del pref 11800"):
		r.bypass = false
	case strings.Contains(line, "rule add pref 11810"):
		r.tunnelRule = true
	case strings.Contains(line, "rule del pref 11810"):
		r.tunnelRule = false
	default:
		return nil, errors.New("unexpected command: " + line)
	}
	return nil, nil
}
func TestV11110AbsentFIBTableAllowsRoutesAndCleanup(t *testing.T) {
	r := &v11110IPRunner{}
	o := Operations{R: r}
	if e := o.checkRules("-4"); e != nil {
		t.Fatalf("absent fresh FIB table rejected: %v", e)
	}
	c := valid()
	c.Endpoints = c.Endpoints[:1]
	// Routes() requires a guard; verify install + delete using the ip runner
	// with the only firewall query fulfilled by a separate forwarder.
	f := &v11110GuardRunner{ip: r}
	o.R = f
	if e := o.Routes(c); e != nil {
		t.Fatalf("initial route install: %v", e)
	}
	if !r.routes || !r.bypass || !r.tunnelRule {
		t.Fatal("missing expected route/rules")
	}
	if e := o.ClearRoutes(c); e != nil {
		t.Fatalf("route cleanup: %v", e)
	}
	if r.routes || r.bypass || r.tunnelRule {
		t.Fatal("stale bypass or route survived cleanup")
	}
	if e := o.ClearRoutes(c); e != nil {
		t.Fatalf("idempotent cleanup: %v", e)
	}
	if e := o.Routes(c); e != nil {
		t.Fatalf("re-activation after reset-routing: %v", e)
	}
}

type v11110GuardRunner struct {
	ip     *v11110IPRunner
	config *Config
}

func (f *v11110GuardRunner) Run(ctx context.Context, b []byte, cmd string, args ...string) ([]byte, error) {
	if cmd == "nft" && strings.Join(args, " ") == "-j list table inet chimera_guard" {
		c := valid()
		c.Endpoints = c.Endpoints[:1]
		if f.config != nil {
			c = *f.config
		}
		return []byte(v11176MockPolicyJSON(c)), nil
	}
	if cmd == "nft" && strings.Join(args, " ") == "list table inet chimera_guard" {
		return []byte("table inet chimera_guard {}"), nil
	}
	return f.ip.Run(ctx, b, cmd, args...)
}
func TestV11110RefusesForeignReservedBypassRules(t *testing.T) {
	r := &v11110IPRunner{bypass: true, foreignRule: "11800: from all to 198.51.100.20 lookup main"}
	o := Operations{R: r}
	c := valid()
	c.Endpoints = c.Endpoints[:1]
	if err := o.ClearRoutes(c); err == nil {
		t.Fatal("deleted or accepted unknown reserved-priority rule")
	}
	for _, call := range r.calls {
		if strings.Contains(call, "rule del pref 11800") {
			t.Fatal("deleted rule before validating priority ownership")
		}
	}
}
func TestV11110RejectsOtherRouteLookupFailures(t *testing.T) {
	o := Operations{R: &v11110IPRunner{unknownFailure: true}}
	if e := o.checkRules("-4"); e == nil {
		t.Fatal("masked a non-missing-table error")
	}
}
func TestV11110HostPrefixParser(t *testing.T) {
	for _, dest := range []string{"203.0.113.10", "203.0.113.10/32", "2001:db8::a", "2001:db8::a/128"} {
		actual, ok := transportRuleDestination("11800: from all to " + dest + " lookup main")
		if !ok || actual != dest {
			t.Fatalf("failed to parse %q", dest)
		}
	}
	for _, bad := range []string{"11800: from all to 203.0.113.10 lookup 100", "11800: from all to 203.0.113.10 lookup main fwmark 1", "11800: from 1.2.3.4 to 203.0.113.10 lookup main"} {
		if _, ok := transportRuleDestination(bad); ok {
			t.Fatalf("accepted foreign rule %s", bad)
		}
	}
}
