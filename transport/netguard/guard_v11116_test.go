// SPDX-License-Identifier: Apache-2.0

package netguard

import (
	"context"
	"strings"
	"testing"
)

// A foreign reserved rule must be rejected BEFORE ANY routing change.
func TestV11116CleanupPreflightsAllRulesBeforeDeleting(t *testing.T) {
	r := &v11110IPRunner{table: true, routes: true, bypass: true, tunnelRule: true, foreignRule: "11800: from all to 198.51.100.20 lookup main"}
	c := valid()
	c.Endpoints = c.Endpoints[:1]
	o := Operations{R: r}
	if err := o.ClearRoutes(c); err == nil {
		t.Fatal("accepted foreign rule")
	}
	if !r.routes || !r.bypass || !r.tunnelRule {
		t.Fatal("partially removed routes on preflight failure")
	}
	for _, cmd := range r.calls {
		if strings.Contains(cmd, " rule del ") || strings.Contains(cmd, " route del ") {
			t.Fatalf("mutated state before full preflight: %q", cmd)
		}
	}
}

func TestV11116CleanupPreflightsRouteBeforeDeleting(t *testing.T) {
	r := &v11110IPRunner{table: true, routes: true, bypass: true, tunnelRule: true}
	o := Operations{R: &v11116ForeignRouteRunner{r}}
	c := valid()
	c.Endpoints = c.Endpoints[:1]
	if err := o.ClearRoutes(c); err == nil {
		t.Fatal("accepted foreign route")
	}
	if !r.routes || !r.bypass || !r.tunnelRule {
		t.Fatal("mutated state before route preflight")
	}
	for _, cmd := range r.calls {
		if strings.Contains(cmd, " rule del ") || strings.Contains(cmd, " route del ") {
			t.Fatalf("mutated state before complete preflight: %q", cmd)
		}
	}
}

type v11116ForeignRouteRunner struct{ base *v11110IPRunner }

func (r *v11116ForeignRouteRunner) Run(ctx context.Context, b []byte, cmd string, args ...string) ([]byte, error) {
	result, err := r.base.Run(ctx, b, cmd, args...)
	if cmd == "ip" && strings.Contains(strings.Join(args, " "), "route show table 11806") && err == nil {
		return []byte("default dev chimera0 scope link\ndefault via 198.51.100.2 dev eth0\n"), nil
	}
	return result, err
}
