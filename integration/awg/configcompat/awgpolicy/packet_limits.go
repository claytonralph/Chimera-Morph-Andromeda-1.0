// SPDX-License-Identifier: Apache-2.0

// Package awgpolicy holds the size bounds Chimera applies to AmneziaWG padding
// settings (S1-S4) before a profile reaches the backend.
package awgpolicy

import (
	"fmt"
)

const minimumReadPacketBytes = 40
const safeUDPLength = 65535 - 40 - 8

func MaxSafeS4(bufferBytes, transportSize int) uint32 {
	n := bufferBytes - transportSize - minimumReadPacketBytes
	if n < 0 {
		return 0
	}
	if n > 65535 {
		n = 65535
	}
	return uint32(n)
}
func ValidateS4(value uint32, bufferBytes, transportSize int) error {
	if bufferBytes < transportSize+minimumReadPacketBytes || value > MaxSafeS4(bufferBytes, transportSize) {
		return fmt.Errorf("s4=%d exceeds safe buffer headroom (maximum %d for %d bytes)", value, MaxSafeS4(bufferBytes, transportSize), bufferBytes)
	}
	return nil
}
func HandshakeCeiling(capacity int) int {
	if capacity < safeUDPLength {
		return capacity
	}
	return safeUDPLength
}
func ValidateHandshakePadding(padding uint32, messageSize, capacity int) error {
	limit := HandshakeCeiling(capacity)
	if messageSize <= 0 || limit <= 0 || int64(padding)+int64(messageSize) > int64(limit) {
		return fmt.Errorf("handshake padding %d plus message %d exceeds safe UDP limit %d", padding, messageSize, limit)
	}
	return nil
}
func ValidateHandshakePaddings(s1, s2, s3 uint32, capacity, initSize, responseSize, cookieSize int) error {
	for _, entry := range []struct {
		name    string
		padding uint32
		size    int
	}{
		{"s1", s1, initSize}, {"s2", s2, responseSize}, {"s3", s3, cookieSize},
	} {
		if err := ValidateHandshakePadding(entry.padding, entry.size, capacity); err != nil {
			return fmt.Errorf("%s: %w", entry.name, err)
		}
	}
	return nil
}

func ValidateS4MTU(s4 uint32, mtu int32, capacity, transportSize int) error {
	if s4 == 0 && mtu <= 0 {
		return nil
	}
	if mtu <= 0 {
		return fmt.Errorf("TUN MTU unknown; refusing nonzero s4")
	}
	limit := HandshakeCeiling(capacity)
	if int64(mtu)+int64(transportSize)+int64(s4) > int64(limit) {
		return fmt.Errorf("s4=%d plus TUN MTU %d and transport overhead %d exceeds UDP/buffer ceiling %d", s4, mtu, transportSize, limit)
	}
	return ValidateS4(s4, capacity, transportSize)
}
