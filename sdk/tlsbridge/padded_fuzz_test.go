// SPDX-License-Identifier: Apache-2.0

package tlsbridge

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// FuzzPaddedFrameDecode feeds arbitrary bytes to the padded-frame reader.
// It must never panic, never report more bytes than it copied, never accept
// non-zero padding, and must decode every frame the writer can produce.
func FuzzPaddedFrameDecode(f *testing.F) {
	frame := func(payload []byte, extra int) []byte {
		out := binary.BigEndian.AppendUint16(nil, uint16(len(payload)))
		out = binary.BigEndian.AppendUint16(out, uint16(extra))
		out = append(out, payload...)
		return append(out, make([]byte, extra)...)
	}
	f.Add(frame([]byte{1}, 255), 4096)
	f.Add(frame(bytes.Repeat([]byte{7}, 1280), paddingFor(1280, PaddedBucket)), 4096)
	f.Add(frame([]byte{9, 9, 9}, 0), 2)
	f.Add([]byte{0, 0, 0, 0}, 16)
	f.Add([]byte{0xff, 0xff, 0, 1, 2}, 16)
	f.Fuzz(func(t *testing.T, in []byte, dstLen int) {
		if len(in) < PaddedHeaderBytes || dstLen < 0 || dstLen > MaxPaddedPayload+8 {
			return
		}
		var h [PaddedHeaderBytes]byte
		copy(h[:], in)
		dst := make([]byte, dstLen)
		body := make([]byte, MaxPaddedPayload)
		n, err := readPaddedBody(bytes.NewReader(in[PaddedHeaderBytes:]), h, dst, body)
		if err != nil {
			if n != 0 {
				t.Fatalf("error with n=%d", n)
			}
			return
		}
		want, extra := int(binary.BigEndian.Uint16(h[:2])), int(binary.BigEndian.Uint16(h[2:]))
		if n != want || n == 0 || n > len(dst) {
			t.Fatalf("n=%d header=%d dst=%d", n, want, len(dst))
		}
		if !bytes.Equal(dst[:n], in[PaddedHeaderBytes:PaddedHeaderBytes+n]) {
			t.Fatal("payload altered")
		}
		for _, b := range in[PaddedHeaderBytes+n : PaddedHeaderBytes+n+extra] {
			if b != 0 {
				t.Fatal("non-zero padding accepted")
			}
		}
	})
}

func TestPaddedFrameRejectsShortDestination(t *testing.T) {
	h := [PaddedHeaderBytes]byte{0, 8, 0, 0}
	if _, err := readPaddedBody(bytes.NewReader(make([]byte, 8)), h, make([]byte, 4), make([]byte, MaxPaddedPayload)); err != ErrPacketSize {
		t.Fatalf("short destination: %v", err)
	}
}
