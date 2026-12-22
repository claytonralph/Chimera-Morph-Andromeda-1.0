// SPDX-License-Identifier: Apache-2.0

package netguard

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// This fixture models nftables' documented JSON expression format. It is not
// a substitute for an actual nft -j listing on a privileged Linux host.
func v11176MockPolicyJSON(c Config) string {
	entries := []any{
		map[string]any{"metainfo": map[string]any{"json_schema_version": 1}},
		map[string]any{"table": map[string]any{"family": "inet", "name": Table}},
		map[string]any{"chain": map[string]any{"family": "inet", "table": Table, "name": "output", "type": "filter", "hook": "output", "prio": -50, "policy": "drop"}},
	}
	for _, expr := range expectedPolicyExpressions(c) {
		entries = append(entries, map[string]any{"rule": map[string]any{"family": "inet", "table": Table, "chain": "output", "expr": expr}})
	}
	b, _ := json.Marshal(map[string]any{"nftables": entries})
	return string(b)
}

type v11176Runner struct {
	fakeRunner
	jsonText string
}

func (f *v11176Runner) Run(ctx context.Context, in []byte, cmd string, args ...string) ([]byte, error) {
	if cmd == "nft" && strings.Join(args, " ") == "-j list table inet chimera_guard" {
		f.calls = append(f.calls, "nft "+strings.Join(args, " "))
		return []byte(f.jsonText), nil
	}
	return f.fakeRunner.Run(ctx, in, cmd, args...)
}
func TestV11176PolicyMatchesAllLiveAllowRules(t *testing.T) {
	for _, dhcp := range []bool{false, true} {
		c := valid()
		c.AllowDHCP = dhcp
		if err := verifyLivePolicyJSON([]byte(v11176MockPolicyJSON(c)), c); err != nil {
			t.Fatal(err)
		}
	}
}
func TestV11176RejectsBroadeningOrDivergence(t *testing.T) {
	c := valid()
	original := v11176MockPolicyJSON(c)
	for _, tc := range []struct{ name, data string }{
		{"invalid_json", "{"},
		{"missing_rule", strings.Replace(original, `"expr"`, `"other"`, 1)},
		{"wrong_uid", strings.Replace(original, `"right":997`, `"right":998`, 1)},
		{"wrong_ip", strings.Replace(original, `203.0.113.10`, `198.51.100.123`, 1)},
		{"wrong_port", strings.Replace(original, `"right":443`, `"right":53`, 1)},
		{"permissive_chain", strings.Replace(original, `"policy":"drop"`, `"policy":"accept"`, 1)},
		{"wrong_hook", strings.Replace(original, `"hook":"output"`, `"hook":"forward"`, 1)},
		{"accept_all", strings.Replace(original, `"right":"lo"`, `"right":"eth0"`, 1)},
		{"unexpected_extra_rule", strings.Replace(original, `"nftables":[`, `"nftables":[{"rule":{"family":"inet","table":"chimera_guard","chain":"output","expr":[{"accept":null}]}},`, 1)},
		{"unknown_object", strings.Replace(original, `"nftables":[`, `"nftables":[{"set":{}},`, 1)},
		{"missing_chain", strings.Replace(original, `"chain":{"family"`, `"ignored":{"family"`, 1)},
		{"unexpected_dhcp", v11176MockPolicyJSON(func() Config { x := valid(); x.AllowDHCP = true; return x }())},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := verifyLivePolicyJSON([]byte(tc.data), c); err == nil {
				t.Fatal("accepted modified firewall: " + tc.name)
			}
		})
	}
}
func TestV11176RejectsModifiedPolicyBeforeRouteOrDNS(t *testing.T) {
	c := valid()
	hostile := strings.Replace(v11176MockPolicyJSON(c), `"right":997`, `"right":998`, 1)
	f := &v11176Runner{fakeRunner: fakeRunner{guard: true}, jsonText: hostile}
	o := Operations{R: f}
	if err := o.Routes(c); err == nil {
		t.Fatal("routes accepted altered firewall")
	}
	if err := o.DNS(c); err == nil {
		t.Fatal("DNS accepted altered firewall")
	}
	for _, line := range f.calls {
		if strings.Contains(line, " route add ") || strings.Contains(line, "resolvectl ") {
			t.Fatalf("mutated networking despite invalid policy: %q", line)
		}
	}
}

func TestV11176NativeNFT116Membership(t *testing.T) {
	c := valid()
	native := strings.Replace(v11176MockPolicyJSON(c), `"op":"in"`, `"op":"=="`, 1)
	if err := verifyLivePolicyJSON([]byte(native), c); err != nil {
		t.Fatalf("native nftables 1.1.6 membership rejected: %v", err)
	}
	for _, tc := range []struct{ name, data string }{
		{"extra_type", strings.Replace(native, `"nd-router-solicit"]`, `"nd-router-solicit","echo-request"]`, 1)},
		{"missing_type", strings.Replace(native, `"nd-neighbor-advert",`, "", 1)},
		{"wrong_field", strings.Replace(native, `"field":"type"`, `"field":"code"`, 1)},
		{"negated", strings.Replace(native, `"op":"==","right":{"set"`, `"op":"!=","right":{"set"`, 1)},
		{"wrong_uid", strings.Replace(native, `"right":997`, `"right":998`, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.data == native {
				t.Fatal("mutation did not apply")
			}
			if err := verifyLivePolicyJSON([]byte(tc.data), c); err == nil {
				t.Fatal("accepted changed firewall")
			}
		})
	}
}
