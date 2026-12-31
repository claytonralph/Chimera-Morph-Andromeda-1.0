// SPDX-License-Identifier: Apache-2.0

package awgadapter

// KeepBlocked is for moving from one server to another. While it is on, ending
// a full-tunnel session leaves its kill switch in place, and the next session
// replaces it in one step. Nothing leaves the computer in between, except to
// the servers' own addresses, by Chimera.
//
// The caller has to end this: with a session that stands and KeepBlocked
// switched off again, or with RecoverHost.
func (m *Manager) KeepBlocked(on bool) {
	m.keepBlocked.Store(on)
	if on && holdTunnel != nil {
		holdTunnel()
	}
}

// holdTunnel keeps the present tunnel in place where the tunnel itself is the
// kill switch.
var holdTunnel func()

func (a *ApplicationManager) KeepBlocked(on bool) { a.manager.KeepBlocked(on) }

// CanKeepBlocked reports whether this installation's kill switch can do that.
func CanKeepBlocked() bool { return canKeepBlocked() }

// NetworkPresent reports whether this computer has a way out at all, apart
// from the VPN. Without one, an unreachable server says nothing.
func NetworkPresent() bool { return networkPresent() }
