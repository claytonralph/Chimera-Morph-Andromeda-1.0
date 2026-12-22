// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	qb "chimera.dev/quicbridge"
	"testing"
)

func TestH3CarrierReceiveStatsSurviveWorkerStop(t *testing.T) {
	done := make(chan struct{})
	m := &managedCarrier{mode: "http3", done: done, http3Receive: func() qb.MASQUERXStats { return qb.MASQUERXStats{Overflow: 74, Forwarded: 26} }}
	s := m.status()
	if s.HTTP3Receive == nil || s.HTTP3Receive.Overflow != 74 || !s.Running {
		t.Fatal(s)
	}
	close(done)
	s = m.status()
	if s.HTTP3Receive == nil || s.HTTP3Receive.Forwarded != 26 || s.Running || !s.StoppedUnexpectedly {
		t.Fatal(s)
	}
	m = &managedCarrier{mode: "quic", done: make(chan struct{})}
	if m.status().HTTP3Receive != nil {
		t.Fatal("invented HTTP/3 evidence for QUIC")
	}
}
