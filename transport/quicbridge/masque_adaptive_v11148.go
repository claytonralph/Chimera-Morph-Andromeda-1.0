// SPDX-License-Identifier: Apache-2.0

package quicbridge

// V11.148 experimental HTTP/3 CONNECT-UDP v3 fragmentation. Unlike v2,
// fragment offsets permit a new nonce and smaller chunks after a QUIC
// DatagramTooLargeError. Frames and every reassembled packet are strictly
// bounded, and no partial packet reaches the local WireGuard UDP socket.
import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	quic "github.com/quic-go/quic-go"
	"net/http"
	"time"
)

const (
	masqueAdaptiveValue          = "v3"
	masqueAdaptiveTag       byte = 0xa2
	masqueAdaptiveHeader         = 15 // tag, nonce[8], byte offset[2], total[2], reserved[2]
	masqueAdaptiveMinWire        = 192
	masqueAdaptiveMaxPieces      = 32
	masqueAdaptiveAttempts       = 6
)

func masqueCapabilityValue(adaptive bool) string {
	if adaptive {
		return masqueAdaptiveValue
	}
	return masqueLargeValue
}

func masqueCapabilityMatchesMode(h http.Header, large, adaptive bool) bool {
	if adaptive && !large {
		return false
	}
	values := h.Values(masqueLargeHeader)
	if !large {
		return len(values) == 0
	}
	return len(values) == 1 && values[0] == masqueCapabilityValue(adaptive)
}

func sendMASQUEDataMode(s masqueDatagramSender, packet []byte, large, adaptive bool) error {
	if !adaptive {
		return sendMASQUEData(s, packet, large)
	}
	if !large {
		return errMASQUEPayload
	}
	return sendMASQUEAdaptive(s, packet)
}

// A failed attempt can leave orphan fragments on the far end. A new random
// nonce prevents accidental mixing; orphan state is bounded and expires.
// No application-level retransmission is attempted after successful sends:
// this retries only locally rejected oversized datagrams, not packet loss.
func sendMASQUEAdaptive(s masqueDatagramSender, packet []byte) error {
	budget := MaxWirePacket + 1
	return sendMASQUEAdaptiveBudget(s, packet, &budget)
}

// The budget is scoped to one authenticated CONNECT stream. A successfully
// learned smaller ceiling carries forward without leaking across sessions.
func sendMASQUEAdaptiveBudget(s masqueDatagramSender, packet []byte, wireBudget *int) error {
	// The negotiated transport budget is mandatory state. A missing pointer
	// must not panic or bypass the wire-size admission check.
	if wireBudget == nil {
		return errMASQUEPayload
	}
	if len(packet) == 0 {
		return nil
	}
	if len(packet) > MASQUELargePacket {
		return errMASQUEPayload
	}
	budget := *wireBudget // including context varint
	if budget < masqueAdaptiveMinWire || budget > MaxWirePacket+1 {
		return errMASQUEPayload
	}
	for attempt := 0; attempt < masqueAdaptiveAttempts; attempt++ {
		var nonce [8]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return err
		}
		var mtuErr *quic.DatagramTooLargeError
		for offset := 0; offset < len(packet); {
			n := budget - 1 - masqueAdaptiveHeader // one-byte context, authenticated header
			if n > len(packet)-offset {
				n = len(packet) - offset
			}
			if n <= 0 {
				return errMASQUEPayload
			}
			frame := make([]byte, masqueAdaptiveHeader+n)
			frame[0] = masqueAdaptiveTag
			copy(frame[1:9], nonce[:])
			binary.BigEndian.PutUint16(frame[9:11], uint16(offset))
			binary.BigEndian.PutUint16(frame[11:13], uint16(len(packet)))
			copy(frame[masqueAdaptiveHeader:], packet[offset:offset+n])
			err := s.SendDatagram(makeContextDatagram(frame))
			if err != nil {
				if !errors.As(err, &mtuErr) {
					return err
				}
				break
			}
			offset += n
		}
		if mtuErr == nil {
			*wireBudget = budget
			return nil
		}
		// Quic-go's advertised ceiling can include framing differences between
		// HTTP/3 request streams and the underlying QUIC connection. Reserve 32
		// bytes and force shrink even if the hint is unexpectedly unchanged.
		next := budget - 64
		if hinted := int(mtuErr.MaxDatagramPayloadSize) - 32; hinted < next {
			next = hinted
		}
		if next >= budget {
			next = budget - 64
		}
		if next < masqueAdaptiveMinWire {
			return mtuErr
		}
		budget = next
	}
	return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: int64(budget)}
}

type adaptiveSpan struct{ start, end int }
type adaptiveMessage struct {
	created         time.Time
	total, received int
	bytes           []byte
	spans           []adaptiveSpan
}
type masqueAdaptiveAssembler struct {
	pending map[[8]byte]*adaptiveMessage
	evicted uint64
}

func (a *masqueAdaptiveAssembler) accept(frame []byte, now time.Time) ([]byte, bool, error) {
	if len(frame) < masqueAdaptiveHeader+1 || len(frame) > MaxWirePacket || frame[0] != masqueAdaptiveTag || frame[13] != 0 || frame[14] != 0 {
		return nil, false, errMASQUEFragment
	}
	offset := int(binary.BigEndian.Uint16(frame[9:11]))
	total := int(binary.BigEndian.Uint16(frame[11:13]))
	size := len(frame) - masqueAdaptiveHeader
	if total < 1 || total > MASQUELargePacket || offset >= total || size > total-offset {
		return nil, false, errMASQUEFragment
	}
	if a.pending == nil {
		a.pending = make(map[[8]byte]*adaptiveMessage)
	}
	for key, p := range a.pending {
		if now.Before(p.created) || now.Sub(p.created) > masquePendingLife {
			delete(a.pending, key)
		}
	}
	var id [8]byte
	copy(id[:], frame[1:9])
	p := a.pending[id]
	if p == nil {
		if len(a.pending) >= masquePendingMax {
			// A lost fragment must not lock out all new packets until expiry.
			// Evict only an incomplete message, never release partial data.
			var oldest [8]byte
			var created time.Time
			first := true
			for id, entry := range a.pending {
				if first || entry.created.Before(created) {
					oldest, created, first = id, entry.created, false
				}
			}
			delete(a.pending, oldest)
			a.evicted++
		}
		p = &adaptiveMessage{created: now, total: total, bytes: make([]byte, total)}
		a.pending[id] = p
	} else if p.total != total {
		return nil, false, errMASQUEFragment
	}
	if len(p.spans) >= masqueAdaptiveMaxPieces {
		return nil, false, errMASQUEFragment
	}
	end := offset + size
	for _, span := range p.spans {
		if offset < span.end && span.start < end {
			return nil, false, errMASQUEFragment
		}
	}
	copy(p.bytes[offset:end], frame[masqueAdaptiveHeader:])
	p.spans = append(p.spans, adaptiveSpan{offset, end})
	p.received += size
	if p.received < total {
		return nil, false, nil
	}
	delete(a.pending, id)
	if p.received != total {
		return nil, false, errMASQUEFragment
	}
	return p.bytes, true, nil
}
