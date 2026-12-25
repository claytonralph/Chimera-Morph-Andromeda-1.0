// SPDX-License-Identifier: Apache-2.0

package dataplaneengine

import (
	"encoding/binary"
	"time"

	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
	morph "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/morphengine/morph"
)

// IPVerdict carries the authenticated inner packet and the originating source
// bytes. The adapter is responsible for peer-specific AllowedIPs authorization.
// A rejected IP packet must never be forwarded to TUN.
type IPVerdict struct {
	Payload []byte
	Source  []byte
	Version uint8
	Valid   bool
}

// InspectAuthenticatedIP is the entire inner IPv4/IPv6 length and source
// decoder. Its caller must first authenticate AEAD and reject replays.
// No untrusted plaintext is permitted to bypass this validation.
func InspectAuthenticatedIP(packet []byte) IPVerdict {
	if len(packet) == 0 {
		return IPVerdict{}
	}
	switch packet[0] >> 4 {
	case 4:
		if len(packet) < 20 {
			return IPVerdict{}
		}
		// IPv4 IHL counts 32-bit words and must describe a complete header.
		// The authenticated packet cannot be admitted with a truncated
		// options area or a total length shorter than its own header.
		headerBytes := int(packet[0]&0x0f) * 4
		n := int(binary.BigEndian.Uint16(packet[2:4]))
		if headerBytes < 20 || headerBytes > len(packet) || n < headerBytes || n > len(packet) {
			return IPVerdict{}
		}
		return IPVerdict{Payload: packet[:n], Source: packet[12:16], Version: 4, Valid: true}
	case 6:
		if len(packet) < 40 {
			return IPVerdict{}
		}
		n := int(binary.BigEndian.Uint16(packet[4:6])) + 40
		if n > len(packet) {
			return IPVerdict{}
		}
		return IPVerdict{Payload: packet[:n], Source: packet[8:24], Version: 6, Valid: true}
	default:
		return IPVerdict{}
	}
}

// ObserveAuthenticatedPacket runs strictly after successful anti-replay and
// AEAD verification, including authenticated keepalive packets.
func ObserveAuthenticatedPacket(config *morph.DeviceConfig, peer *morph.PeerRuntime, now time.Time) {
	if config.Enabled.Load() && config.Adaptive.Load() {
		peer.Feedback.Observe(now, morph.SignalAuthenticatedInbound)
	}
}

// ReceiveBatch records a complete locally validated receive batch. It does
// not claim successful TUN delivery or remote roundtrip confirmation.
func ReceiveBatch(config *morph.DeviceConfig, peer *morph.PeerRuntime, batch InboundBatch, observe func(morph.V102Kind)) {
	if config.V93LiveObserver.Load() && batch.Validated > 0 && peer.V1010 != nil {
		peer.V1010.ObserveValidatedReceiveBatch(batch.Validated)
		if observe != nil {
			observe(morph.V102AuthenticatedIncoming)
		}
	}
}

func AccountInbound(state contracts.InnerTrafficEvidence, now time.Time) {
	state.InboundInner(now.UnixNano())
}

// InboundBatch owns the authenticated receive-batch accounting and completion
// decisions. The device provides only AEAD/replay results and performs TUN IO.
type InboundBatch struct {
	Tail          int
	Validated     uint64
	ReceivedBytes uint64
	DataSeen      bool
	Forwarded     int
}

func NewInboundBatch() InboundBatch { return InboundBatch{Tail: -1} }

// Admitted runs after both AEAD authentication and replay-filter acceptance.
func (b *InboundBatch) Admitted(index, plaintextBytes, protocolOverhead int) {
	b.Tail = index
	b.Validated++
	b.ReceivedBytes += uint64(plaintextBytes + protocolOverhead)
}

// InnerDataFound is intentionally before IP and AllowedIPs validation: even
// rejected authenticated inner packets count as data activity for keepalive.
func (b *InboundBatch) InnerDataFound() { b.DataSeen = true }
func (b *InboundBatch) ForwardedInner() { b.Forwarded++ }
