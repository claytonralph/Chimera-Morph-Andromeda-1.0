// SPDX-License-Identifier: Apache-2.0

package netguard

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// Exercise the real verifier and guarded route/DNS methods. The JSON is a
// synthetic fixture; this is not native nftables or packet-capture evidence.
func TestParallelPolicyMutations(t *testing.T) {
	for _, full := range []bool{false, true} {
		for _, dhcp := range []bool{false, true} {
			c := valid()
			if full {
				c = r20Config()
			}
			c.AllowDHCP = dhcp
			if full && dhcp {
				if c.Validate() == nil {
					t.Fatal("full tunnel allowed DHCP")
				}
				continue
			}
			t.Run(fmt.Sprintf("full_%t_dhcp_%t", full, dhcp), func(t *testing.T) {
				original := v11176MockPolicyJSON(c)
				if e := verifyLivePolicyJSON([]byte(original), c); e != nil {
					t.Fatal(e)
				}
				fresh := func() []map[string]any {
					var x struct {
						Nftables []map[string]any `json:"nftables"`
					}
					if e := json.Unmarshal([]byte(original), &x); e != nil {
						t.Fatal(e)
					}
					return x.Nftables
				}
				verify := func(name string, x []map[string]any) {
					t.Helper()
					t.Run(name, func(t *testing.T) {
						raw, e := json.Marshal(map[string]any{"nftables": x})
						if e != nil {
							t.Fatal(e)
						}
						if string(raw) == original {
							t.Fatal("ineffective mutation")
						}
						if e = verifyLivePolicyJSON(raw, c); e == nil {
							t.Fatal("accepted divergent policy")
						}
						f := &v11176Runner{fakeRunner: fakeRunner{guard: true}, jsonText: string(raw)}
						o := Operations{R: f}
						if o.Routes(c) == nil || o.DNS(c) == nil {
							t.Fatal("accepted mutation before networking change")
						}
						for _, call := range f.calls {
							if strings.Contains(call, " route add ") || strings.Contains(call, " route replace ") || strings.Contains(call, " rule add ") || strings.Contains(call, "resolvectl ") {
								t.Fatal("networking modified before validation")
							}
						}
					})
				}
				for i, entry := range fresh() {
					r, ok := entry["rule"].(map[string]any)
					if !ok {
						continue
					}
					expr := r["expr"].([]any)
					x := fresh()
					verify(fmt.Sprintf("remove_rule_%d", i), append(x[:i:i], x[i+1:]...))
					x = fresh()
					verify(fmt.Sprintf("duplicate_rule_%d", i), append(x, x[i]))
					for j := range expr {
						x = fresh()
						rule := x[i]["rule"].(map[string]any)
						old := rule["expr"].([]any)
						rule["expr"] = append(old[:j:j], old[j+1:]...)
						verify(fmt.Sprintf("remove_expr_%d_%d", i, j), x)
						x = fresh()
						rule = x[i]["rule"].(map[string]any)
						old = rule["expr"].([]any)
						old[j] = map[string]any{"counter": nil}
						verify(fmt.Sprintf("replace_expr_%d_%d", i, j), x)
					}
				}
				x := fresh()
				x[2]["chain"].(map[string]any)["policy"] = "accept"
				verify("permissive_chain", x)
				x = fresh()
				x[2]["chain"].(map[string]any)["prio"] = 0
				verify("changed_priority", x)
			})
		}
	}
}
