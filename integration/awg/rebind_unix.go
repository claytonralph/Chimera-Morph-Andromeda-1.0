// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin

package awgadapter

import "time"

// rebindAfterRoam re-opens the VPN sockets after the physical network
// changed, so the next packets leave through the new interface.
func (m *Manager) rebindAfterRoam(cfg Config) {
	m.mu.Lock()
	dev, autopilot := m.dev, m.autopilot != nil
	m.mu.Unlock()
	if dev == nil {
		return
	}
	if err := reopenSockets(dev, 5, 200*time.Millisecond); err != nil {
		m.log("WARN", "Mobility: socket rebind after network change failed: %v", err)
	}
	if c := cfg.Interface.Carrier.Mode; c != "" && c != "direct" {
		return // managed carriers re-establish through their own supervisor
	}
	if autopilot {
		// The tunnel may be on another transport or port than the profile's
		// first one, and only Autopilot knows which. Opening the sockets again
		// has already dropped the old source address.
		return
	}
	// Re-set direct endpoints so the cached source address of the old
	// network is dropped and the next packet is routed afresh.
	for _, p := range cfg.Peers {
		if p.Endpoint == "" {
			continue
		}
		if err := dev.IpcSet("public_key=" + p.PublicKey + "\nupdate_only=true\nendpoint=" + p.Endpoint + "\n"); err != nil {
			m.log("WARN", "Mobility: endpoint refresh failed: %v", err)
		}
	}
}
