// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"encoding/binary"
	"testing"
)

func TestOpeningPacketsAskForSmallerAnswers(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		for _, options := range [][]byte{
			{2, 4, 0x05, 0x28, 1, 1, 4, 2},
			{1, 2, 4, 0x05, 0x28, 1, 1, 0},
			{2, 4, 0x02, 0x58, 0, 0, 0, 0}, // small already
			{9, 200, 0, 0, 0, 0, 0, 0},
			{9, 0, 0, 0, 0, 0, 0, 2},
		} {
			tcp := make([]byte, 20+len(options))
			tcp[12], tcp[13] = byte(len(tcp)/4)<<4, 2
			copy(tcp[20:], options)
			header := make([]byte, 20)
			header[0], header[9] = 0x45, 6
			from := 12
			if v6 {
				header = make([]byte, 40)
				header[0], header[6] = 0x60, 6
				from = 8
			}
			for i := from; i < len(header); i++ {
				header[i] = byte(i * 7)
			}
			p := append(header, tcp...)
			sum := func() uint16 {
				return foldSum(addSum(addSum(uint64(6+len(tcp)), p[from:len(header)]), p[len(header):]))
			}
			binary.BigEndian.PutUint16(p[len(header)+16:], ^sum())
			limitTCP(p, 1216)
			if sum() != 0xffff {
				t.Errorf("IPv6 %t, options %v: wrong checksum", v6, options)
			}
			want := uint16(1176)
			if v6 {
				want = 1156
			}
			o := p[len(header)+20:]
			switch {
			case options[0] == 2 && options[2] == 5 && binary.BigEndian.Uint16(o[2:]) != want,
				options[0] == 1 && binary.BigEndian.Uint16(o[3:]) != want,
				options[2] == 2 && binary.BigEndian.Uint16(o[2:]) != 600:
				t.Errorf("IPv6 %t, options %v became %v", v6, options, o)
			}
		}
	}
}

func FuzzOpeningPackets(f *testing.F) {
	f.Add([]byte{0x45, 0, 0, 44, 0, 0, 0, 0, 64, 6, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 0, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0x60, 2, 0, 0, 0, 0, 0, 0, 2, 4, 5, 0xb4}, 1216)
	f.Fuzz(func(_ *testing.T, p []byte, room int) { limitTCP(p, room) })
}
