// SPDX-License-Identifier: Apache-2.0

package awgpolicy

import "testing"

func TestMaxSafeS4(t *testing.T) {
	for _, tc := range []struct {
		buffer, transport int
		want              uint32
	}{
		{1500, 32, 1500 - 32 - minimumReadPacketBytes},
		{60, 32, 0},         // less headroom than one minimum read
		{200000, 32, 65535}, // clamped to the 16-bit field
		{72, 32, 0},         // exactly one minimum read
		{73, 32, 1},         // one byte of headroom
	} {
		if got := MaxSafeS4(tc.buffer, tc.transport); got != tc.want {
			t.Errorf("MaxSafeS4(%d, %d) = %d, want %d", tc.buffer, tc.transport, got, tc.want)
		}
	}
}

func TestValidateS4(t *testing.T) {
	max := MaxSafeS4(1500, 32)
	if err := ValidateS4(max, 1500, 32); err != nil {
		t.Fatalf("largest safe value refused: %v", err)
	}
	if err := ValidateS4(max+1, 1500, 32); err == nil {
		t.Fatal("value above the safe headroom accepted")
	}
	if err := ValidateS4(0, 50, 32); err == nil {
		t.Fatal("buffer without room for one read accepted")
	}
}

func TestHandshakeCeiling(t *testing.T) {
	if got := HandshakeCeiling(1400); got != 1400 {
		t.Fatalf("small capacity changed to %d", got)
	}
	if got := HandshakeCeiling(1 << 20); got != safeUDPLength {
		t.Fatalf("large capacity not clamped to the UDP limit: %d", got)
	}
}

func TestValidateHandshakePaddings(t *testing.T) {
	if err := ValidateHandshakePaddings(10, 20, 30, 1500, 148, 92, 64); err != nil {
		t.Fatalf("ordinary paddings refused: %v", err)
	}
	// s2 plus the response message overflows the capacity.
	err := ValidateHandshakePaddings(0, 1500-92+1, 0, 1500, 148, 92, 64)
	if err == nil || err.Error()[:3] != "s2:" {
		t.Fatalf("overflowing s2 not reported as s2: %v", err)
	}
	if err := ValidateHandshakePadding(0, 0, 1500); err == nil {
		t.Fatal("empty message accepted")
	}
	if err := ValidateHandshakePadding(0, 10, 0); err == nil {
		t.Fatal("zero capacity accepted")
	}
}

func TestValidateS4MTU(t *testing.T) {
	if err := ValidateS4MTU(0, 0, 1500, 32); err != nil {
		t.Fatalf("unset s4 with unknown MTU refused: %v", err)
	}
	if err := ValidateS4MTU(16, 0, 1500, 32); err == nil {
		t.Fatal("nonzero s4 accepted with an unknown MTU")
	}
	if err := ValidateS4MTU(16, 1420, 2048, 32); err != nil {
		t.Fatalf("s4 within the ceiling refused: %v", err)
	}
	if err := ValidateS4MTU(100, 1420, 1500, 32); err == nil {
		t.Fatal("s4 plus MTU above the ceiling accepted")
	}
}
