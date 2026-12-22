// SPDX-License-Identifier: Apache-2.0

package quicbridge

import (
	"errors"
	"testing"
)

type v11276Sender struct{ count int }

func (s *v11276Sender) SendDatagram([]byte) error { s.count++; return nil }

func TestV11276AdaptiveBudgetRejectsMissingState(t *testing.T) {
	s := &v11276Sender{}
	if err := sendMASQUEAdaptiveBudget(s, []byte{1, 2, 3}, nil); !errors.Is(err, errMASQUEPayload) {
		t.Fatalf("missing negotiated budget must fail closed without panic, got: %v", err)
	}
	if s.count != 0 {
		t.Fatal("missing budget transmitted packet")
	}
	budget := MaxWirePacket + 1
	if err := sendMASQUEAdaptiveBudget(s, []byte{1, 2, 3}, &budget); err != nil || s.count != 1 {
		t.Fatalf("valid budget rejected: %v, sent=%d", err, s.count)
	}
}
