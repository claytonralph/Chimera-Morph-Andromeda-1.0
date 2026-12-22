// SPDX-License-Identifier: Apache-2.0

package awgadapter

import c "chimera.dev/contracts"

// Native execution is the existing pre-seal and local-send callback path.
// This does not advertise an outer carrier format or guarantee a positive
// padding decision: safety, MTU and budget checks remain in the Core.
func configuredNativeExecution(cfg Config) c.Capability {
	var supported c.Capability
	if cfg.Interface.ChimeraMorph {
		supported |= c.CapabilityNativeMorph
		if cfg.Interface.ChimeraGenome {
			supported |= c.CapabilityNativeGenome
		}
	}
	return supported
}

// Use exactly the same profile parser and full-tunnel permission as Connect.
// A malformed profile grants no optional execution; Connect retains its
// ordinary validation and detailed error path. This query allocates no TUN,
// carrier or sockets and cannot alter the manager's protection decisions.
func (m *Manager) nativeExecutionForProfile(profile string) c.Capability {
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg, err := parseConfig(profile)
	if err != nil {
		return 0
	}
	return configuredNativeExecution(cfg)
}

// Called with Manager.mu held. The native hooks are installed before Up by
// Manager.Connect; the live Core must agree with the negotiated profile.
func (m *Manager) installedNativeExecutionLocked() c.Capability {
	if m.dev == nil || m.core == nil || m.core.config == nil || m.core.closed.Load() {
		return 0
	}
	var supported c.Capability
	if m.core.config.Enabled.Load() {
		supported |= c.CapabilityNativeMorph
		if m.core.config.Genome.Load() {
			supported |= c.CapabilityNativeGenome
		}
	}
	return supported
}
