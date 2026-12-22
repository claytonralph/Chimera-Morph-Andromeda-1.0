// SPDX-License-Identifier: Apache-2.0

package mobilityengine

import (
	"testing"
)

func TestMobilityObservationPeerIsolation(t *testing.T) {
	a, b := uint64(1), uint64(2)
	m := NewAuthenticatedEndpointObserver[uint64](true)
	m.Observe(a, "192.0.2.1:51820", "192.0.2.1:51820")
	m.Observe(a, "192.0.2.1:51820", "192.0.2.1:51820")
	m.Observe(b, "", "192.0.2.2:51821")
	m.Observe(a, "192.0.2.1:51820", "192.0.2.1:51822")
	m.Observe(a, "192.0.2.1:51822", "not-an-endpoint")
	p, c, match := m.Snapshot()
	if p != 2 || c != 1 || match != 0 {
		t.Fatalf("peers=%d changes=%d matches=%d", p, c, match)
	}
	if m.peers[a].runtime.State.Failover || len(m.peers[a].runtime.State.Candidates) != 1 || m.peers[b].runtime.State.Switches != 0 {
		t.Fatal("observation altered authority or another peer")
	}
	m.Observe(a, "192.0.2.1:51822", "192.0.2.1:51820")
	if _, c, match = m.Snapshot(); c != 2 || match != 1 {
		t.Fatalf("return changes=%d matches=%d", c, match)
	}
	disabled := NewAuthenticatedEndpointObserver[uint64](false)
	disabled.Observe(a, "", "192.0.2.1:51820")
	if p, c, _ := disabled.Snapshot(); p != 0 || c != 0 {
		t.Fatal("disabled tracker recorded evidence")
	}
}

func TestAuthenticatedEndpointCanonicalInitialComparison(t *testing.T) {
	m := NewAuthenticatedEndpointObserver[uint64](true)
	m.Observe(1, "[2001:0db8:0:0:0:0:0:1]:51820", "[2001:db8::1]:51820")
	if p, c, match := m.Snapshot(); p != 1 || c != 0 || match != 1 {
		t.Fatalf("unexpected canonical match %d %d %d", p, c, match)
	}
	m.Observe(1, "", "[::]:51820")
	m.Observe(1, "", "224.0.0.1:51820")
	if p, c, match := m.Snapshot(); p != 1 || c != 0 || match != 1 {
		t.Fatal("invalid endpoint changed state")
	}
}
