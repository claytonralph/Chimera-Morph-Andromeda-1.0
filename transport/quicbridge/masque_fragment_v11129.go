// SPDX-License-Identifier: Apache-2.0

package quicbridge

// Experimental opt-in HTTP/3 CONNECT-UDP logical-packet fragmentation.
// The HTTP Datagram context remains RFC 9298 context 0. Both endpoints must
// negotiate this extension via the authenticated CONNECT request/response.
// Each fragment travels inside an ordinary MTU-bounded QUIC DATAGRAM.
// Loss of any fragment drops its entire logical packet; there is no retry.
import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"time"
)

const (
	MASQUELargePacket      = 4096
	masqueLargeHeader      = "Chimera-Large-Packets"
	masqueLargeValue       = "v2"
	masqueDataTag     byte = 0xa0
	masquePartTag     byte = 0xa1
	masquePartHeader       = 17 // tag, 8-byte nonce, index, count, total, two reserved
	masquePartBytes        = MaxWirePacket - masquePartHeader
	masquePartsMax         = (MASQUELargePacket + masquePartBytes - 1) / masquePartBytes
	masquePendingMax       = 64
	masquePendingLife      = 2 * time.Second
)

type masqueDatagramSender interface{ SendDatagram([]byte) error }

// sendMASQUEData never puts a datagram larger than the configured wire limit
// on the QUIC connection. The caller counts MTU drops without disconnecting.
func sendMASQUEData(s masqueDatagramSender, packet []byte, large bool) error {
	if len(packet) == 0 {
		return nil
	}
	if !large {
		if len(packet) > MaxWirePacket {
			return errMASQUEPayload
		}
		return s.SendDatagram(makeContextDatagram(packet))
	}
	if len(packet) > MASQUELargePacket {
		return errMASQUEPayload
	}
	if len(packet)+1 <= MaxWirePacket {
		d := make([]byte, 1+len(packet))
		d[0] = masqueDataTag
		copy(d[1:], packet)
		return s.SendDatagram(makeContextDatagram(d))
	}
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	parts := (len(packet) + masquePartBytes - 1) / masquePartBytes
	for i := 0; i < parts; i++ {
		start := i * masquePartBytes
		end := start + masquePartBytes
		if end > len(packet) {
			end = len(packet)
		}
		d := make([]byte, masquePartHeader+end-start)
		d[0] = masquePartTag
		copy(d[1:9], nonce[:])
		binary.BigEndian.PutUint16(d[9:11], uint16(i))
		binary.BigEndian.PutUint16(d[11:13], uint16(parts))
		binary.BigEndian.PutUint16(d[13:15], uint16(len(packet)))
		copy(d[masquePartHeader:], packet[start:end])
		if err := s.SendDatagram(makeContextDatagram(d)); err != nil {
			return err
		}
	}
	return nil
}

var errMASQUEPayload = errors.New("HTTP/3 packet exceeds negotiated logical payload limit")
var errMASQUEFragment = errors.New("invalid authenticated HTTP/3 packet fragment")

type masqueMessage struct {
	created time.Time
	size    int
	chunks  [masquePartsMax][]byte
	count   int
	got     int
}
type masqueAssembler struct {
	pending map[[8]byte]*masqueMessage
	evicted uint64
}

func (a *masqueAssembler) accept(p []byte, now time.Time) ([]byte, bool, error) {
	if len(p) < 2 {
		return nil, false, errMASQUEFragment
	}
	if p[0] == masqueDataTag {
		if len(p) > MaxWirePacket {
			return nil, false, errMASQUEFragment
		}
		return p[1:], true, nil
	}
	if p[0] != masquePartTag || len(p) < masquePartHeader+1 || len(p) > MaxWirePacket || p[15] != 0 || p[16] != 0 {
		return nil, false, errMASQUEFragment
	}
	index := int(binary.BigEndian.Uint16(p[9:11]))
	count := int(binary.BigEndian.Uint16(p[11:13]))
	total := int(binary.BigEndian.Uint16(p[13:15]))
	if total <= MaxWirePacket-1 || total > MASQUELargePacket || count < 2 || count > masquePartsMax || count != (total+masquePartBytes-1)/masquePartBytes || index >= count {
		return nil, false, errMASQUEFragment
	}
	want := total - index*masquePartBytes
	if want > masquePartBytes {
		want = masquePartBytes
	}
	if len(p)-masquePartHeader != want {
		return nil, false, errMASQUEFragment
	}
	if a.pending == nil {
		a.pending = make(map[[8]byte]*masqueMessage)
	}
	for k, v := range a.pending {
		if now.Before(v.created) || now.Sub(v.created) > masquePendingLife {
			delete(a.pending, k)
		}
	}
	var key [8]byte
	copy(key[:], p[1:9])
	m := a.pending[key]
	if m == nil {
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
		m = &masqueMessage{created: now, size: total, count: count}
		a.pending[key] = m
	} else if m.size != total || m.count != count {
		return nil, false, errMASQUEFragment
	}
	if m.chunks[index] != nil {
		return nil, false, errMASQUEFragment
	}
	m.chunks[index] = append([]byte(nil), p[masquePartHeader:]...)
	m.got++
	if m.got != m.count {
		return nil, false, nil
	}
	full := make([]byte, 0, m.size)
	for j := 0; j < m.count; j++ {
		full = append(full, m.chunks[j]...)
	}
	delete(a.pending, key)
	if len(full) != total {
		return nil, false, errMASQUEFragment
	}
	return full, true, nil
}
