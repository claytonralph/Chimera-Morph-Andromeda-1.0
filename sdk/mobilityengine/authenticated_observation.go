// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package mobilityengine

import (
	"net/netip"
	"sync"
	"time"
)

// This is observation of a backend-committed authenticated endpoint, not
// authority to probe or select a new remote endpoint. No learned address is
// added to an approved candidate list and no endpoint is exposed in status.
type AuthenticatedEndpointObserver[K comparable] struct {
	enabled bool
	mu      sync.Mutex
	peers   map[K]*mobilityObservation
}

type mobilityObservation struct {
	runtime PeerRuntime
	last    string
}

func NewAuthenticatedEndpointObserver[K comparable](enabled bool) *AuthenticatedEndpointObserver[K] {
	return &AuthenticatedEndpointObserver[K]{enabled: enabled, peers: make(map[K]*mobilityObservation)}
}

// Release forgets every peer once the backend that owns them has closed.
func (m *AuthenticatedEndpointObserver[K]) Release() {
	m.mu.Lock()
	clear(m.peers)
	m.mu.Unlock()
}

func (m *AuthenticatedEndpointObserver[K]) Observe(peer K, previous, current string) {
	if !m.enabled || peer == *new(K) {
		return
	}
	addr, err := netip.ParseAddrPort(current)
	if err != nil || addr.Port() == 0 || addr.Addr().IsUnspecified() || addr.Addr().IsMulticast() {
		return
	}
	current = addr.String()
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.peers[peer]
	now := time.Now()
	if r == nil {
		r = &mobilityObservation{}
		r.runtime.Init()
		// The backend's initial configured address may be retained as a
		// read-only comparison point. It does not grant failover authority.
		var pool []string
		if initial, err := netip.ParseAddrPort(previous); err == nil && initial.Port() != 0 {
			pool = []string{initial.String()}
			previous = initial.String()
		}
		r.runtime.State.ConfigurePool(pool, previous, now)
		m.peers[peer] = r
	}
	if current == r.last {
		return
	}
	r.runtime.State.ObservedEndpoint(current)
	if r.last != "" {
		r.runtime.State.RecordSwitch(r.runtime.State.Selected, now)
	}
	r.last = current
}

func (m *AuthenticatedEndpointObserver[K]) Snapshot() (peers, changes, matches uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.peers {
		peers++
		changes += r.runtime.State.Switches
		if r.runtime.State.Selected >= 0 {
			matches++
		}
	}
	return
}

func (m *AuthenticatedEndpointObserver[K]) Enabled() bool { return m.enabled }
