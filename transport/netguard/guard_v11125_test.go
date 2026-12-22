// SPDX-License-Identifier: Apache-2.0

package netguard

import (
	"context"
	"strings"
	"testing"
)

const v11125MockGuardJSON = `{"nftables":[{"table":{"family":"inet","name":"chimera_guard"}},{"chain":{"family":"inet","table":"chimera_guard","name":"output","type":"filter","hook":"output","prio":-50,"policy":"drop"}},{"rule":{"family":"inet","table":"chimera_guard","chain":"output"}},{"rule":{"family":"inet","table":"chimera_guard","chain":"output"}},{"rule":{"family":"inet","table":"chimera_guard","chain":"output"}}]}`

type v11125UnsafeFirewallRunner struct{ *fakeRunner }

func (r *v11125UnsafeFirewallRunner) Run(ctx context.Context, input []byte, cmd string, args ...string) ([]byte, error) {
	if cmd == "nft" && strings.Join(args, " ") == "-j list table inet chimera_guard" {
		return []byte(strings.Replace(v11125MockGuardJSON, `"policy":"drop"`, `"policy":"accept"`, 1)), nil
	}
	return r.fakeRunner.Run(ctx, input, cmd, args...)
}
func TestV11125UnsafeLiveBarrierRefusesRoutesAndDNS(t *testing.T) {
	r := &v11125UnsafeFirewallRunner{&fakeRunner{guard: true}}
	o := Operations{R: r}
	if err := o.Routes(valid()); err == nil {
		t.Fatal("allowed routing behind permissive output chain")
	}
	if err := o.DNS(valid()); err == nil {
		t.Fatal("allowed DNS change behind permissive output chain")
	}
	for _, s := range r.calls {
		if strings.Contains(s, "route add") || strings.Contains(s, "resolvectl") {
			t.Fatalf("unsafe mutation: %s", s)
		}
	}
}
