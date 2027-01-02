// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"encoding/binary"

	awgtun "github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

// smallerTCP makes the computer ask for TCP packets of at most room bytes, as
// it opens a connection. The websites then send no larger ones, and nothing
// has to be divided on the way.
type smallerTCP struct {
	awgtun.Device
	room int
}

func (t smallerTCP) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := t.Device.Read(bufs, sizes, offset)
	for i := range n {
		limitTCP(bufs[i][offset:offset+sizes[i]], t.room)
	}
	return n, err
}

// limitTCP lowers the segment size in a packet that opens a connection.
func limitTCP(p []byte, room int) {
	var tcp []byte
	headers := 0
	switch {
	case len(p) >= 20 && p[0]>>4 == 4:
		h := int(p[0]&15) * 4
		if p[9] != 6 || h < 20 || len(p) < h+20 || binary.BigEndian.Uint16(p[6:])&0x1fff != 0 {
			return
		}
		tcp, headers = p[h:], 40
	case len(p) >= 60 && p[0]>>4 == 6 && p[6] == 6:
		tcp, headers = p[40:], 60
	default:
		return
	}
	end := int(tcp[12]>>4) * 4
	if tcp[13]&2 == 0 || end < 20 || end > len(tcp) {
		return
	}
	for i := 20; i < end; {
		switch kind := tcp[i]; {
		case kind == 0:
			return
		case kind == 1:
			i++
			continue
		case i+1 >= end || tcp[i+1] < 2 || i+int(tcp[i+1]) > end:
			return
		case kind == 2 && tcp[i+1] == 4:
			old, limit := binary.BigEndian.Uint16(tcp[i+2:]), uint16(max(room-headers, 536))
			if old <= limit {
				return
			}
			binary.BigEndian.PutUint16(tcp[i+2:], limit)
			// RFC 1624. An option can begin at an odd place.
			check := uint64(^binary.BigEndian.Uint16(tcp[16:]))
			if i%2 == 0 {
				check += uint64(^old) + uint64(limit)
			} else {
				check += uint64(^(old<<8 | old>>8)) + uint64(limit<<8|limit>>8)
			}
			binary.BigEndian.PutUint16(tcp[16:], ^foldSum(check))
			return
		}
		i += int(tcp[i+1])
	}
}
