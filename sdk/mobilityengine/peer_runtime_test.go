// SPDX-License-Identifier: Apache-2.0

package mobilityengine

import "testing"

func TestPeerRuntimeOwnsMobilityPolicyWithoutBackend(t *testing.T) {
	var p PeerRuntime
	p.Init()
	if p.State.Selected != -1 {
		t.Fatalf("initial selected=%d", p.State.Selected)
	}
	p.State.Candidates = []string{"192.0.2.1:51820"}
	p.State.Selected = 0
	var second PeerRuntime
	second.Init()
	if second.State.Selected != -1 || len(second.State.Candidates) != 0 {
		t.Fatal("state leaked across peer runtimes")
	}
}
