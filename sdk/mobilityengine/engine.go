// SPDX-License-Identifier: Apache-2.0

// Package mobilityengine owns operator mobility admission and transaction
// preflight independently of the WireGuard device, its Noise identities and
// network interfaces. Backend adapters supply read-only peer snapshots.
package mobilityengine

// PeerView identifies the normalized peer and its currently configured pool.
// ID must reflect decoded peer identity, not user supplied key spelling.
type PeerView struct {
	ID         string
	Exists     bool
	Candidates []string
}

// Resolver validates public keys and snapshots existing peer configuration.
// It must not mutate device/peer state. Repeated calls may see different live
// generations; commit still requires the existing generation fences.
type Resolver func(publicKey string) (PeerView, error)
