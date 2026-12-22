// SPDX-License-Identifier: Apache-2.0

// Package mobilityengine owns Chimera's mobility policy values.
// Original authorship and licensing have NOT been independently cleared.
package mobilityengine

// PeerRuntime owns per-peer mobility policy. All reads and writes are
// serialized by the adapter's endpoint mutex until the versioned adapter
// contract is hardened. The runtime intentionally contains no socket,
// WireGuard peer, packet, endpoint, lock or operating-system timer.
type PeerRuntime struct {
	State State
}

func (r *PeerRuntime) Init() {
	r.State.Selected = -1
}
