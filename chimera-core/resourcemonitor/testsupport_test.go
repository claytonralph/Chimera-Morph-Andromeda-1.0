// SPDX-License-Identifier: Apache-2.0

// Entry points the tests drive. They live in a test file so they are not
// part of the shipped binaries.

package resourcemonitor

// History returns a detached, oldest-first copy of the bounded sample ring.
func (m *Monitor) History() []Sample {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.ring) == 0 {
		return nil
	}
	out := make([]Sample, m.used)
	start := (m.next - m.used + len(m.ring)) % len(m.ring)
	for i := range out {
		out[i] = m.ring[(start+i)%len(m.ring)]
	}
	return out
}
