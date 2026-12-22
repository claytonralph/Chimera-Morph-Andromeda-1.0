// SPDX-License-Identifier: Apache-2.0

package recovery

import (
	"testing"
)

// Invalidated rebinds must not enter the canonical runtime history.
func TestTitanInvalidatedRebindHistory(t *testing.T) {
	d := &titanDevice{recoveryFakeDevice: recoveryFakeDevice{closed: make(chan struct{})}}
	d.after = func() { d.gen.Add(1) }
	r := New(d, t.Logf, nil)
	r.OnStopped(0, "fixture", nil)
	states, cursor, ok := r.Transitions(0)
	if !ok || cursor != 2 || len(states) != 2 || states[0] != Recovering || states[1] != 0 {
		t.Fatalf("invalidated rebind published to observer: %v %d %v", states, cursor, ok)
	}
	d.after = nil
	r.minGap = 0
	r.OnStopped(d.Generation(), "fixture", nil)
	states, cursor, ok = r.Transitions(cursor)
	if !ok || cursor != 4 || len(states) != 2 || states[0] != Recovering || states[1] != ReboundUnverified {
		t.Fatalf("valid recovery lost: %v %d %v", states, cursor, ok)
	}
}
