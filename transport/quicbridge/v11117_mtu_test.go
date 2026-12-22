// SPDX-License-Identifier: Apache-2.0

package quicbridge

import (
	"errors"
	"fmt"
	"testing"

	quic "github.com/quic-go/quic-go"
)

func TestV11117DatagramMTUDropClassification(t *testing.T) {
	tests := []struct {
		name string
		err  error
		drop bool
	}{
		{"smaller negotiated datagram", &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 900}, true},
		{"wrapped too-large", fmt.Errorf("mtu changed: %w", &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 1180}), true},
		{"closed transport", errors.New("connection closed"), false},
		{"no failure", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isDatagramMTUDrop(tt.err); got != tt.drop {
				t.Fatalf("got %t want %t", got, tt.drop)
			}
		})
	}
}
