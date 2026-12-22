// SPDX-License-Identifier: Apache-2.0

package tlsbridge

import (
	"encoding/binary"
	"errors"
	"io"
	"time"
)

const paddedReadyByte = 0x02
const PaddedHeaderBytes = 4

// MaxPaddedPayload includes both the opaque packet and optional padding.
const MaxPaddedPayload = MaxPacket

var ErrPaddedMode = errors.New("tlsbridge: padded frame mode mismatch")
var ErrPaddedFrame = errors.New("tlsbridge: invalid padded frame")

// Runs only after the existing TLS authentication and pin check. Existing
// handshake deadline covers all three messages. No automatic legacy retry.
func negotiatePadded(c io.ReadWriter, server bool) error {
	send := func() error { return writeFull(c, []byte{paddedReadyByte}) }
	recv := func() error {
		var b [1]byte
		if _, e := io.ReadFull(c, b[:]); e != nil {
			return e
		}
		if b[0] != paddedReadyByte {
			return ErrPaddedMode
		}
		return nil
	}
	if server {
		if e := send(); e != nil {
			return e
		}
		if e := recv(); e != nil {
			return e
		}
		return send()
	}
	if e := recv(); e != nil {
		return e
	}
	if e := send(); e != nil {
		return e
	}
	return recv()
}

func readPaddedFrame(s *Session, dst, body []byte) (int, error) {
	defer clear(body)
	var h [PaddedHeaderBytes]byte
	if s.readIdle > 0 {
		if e := s.conn.SetReadDeadline(time.Now().Add(s.readIdle)); e != nil {
			return 0, e
		}
	}
	if _, e := io.ReadFull(s.conn, h[:1]); e != nil {
		return 0, e
	}
	if e := s.conn.SetReadDeadline(time.Now().Add(frameTimeout)); e != nil {
		return 0, e
	}
	if _, e := io.ReadFull(s.conn, h[1:]); e != nil {
		return 0, e
	}
	n, e := readPaddedBody(s.conn, h, dst, body)
	if e != nil {
		return 0, e
	}
	if e := s.conn.SetReadDeadline(time.Time{}); e != nil {
		return 0, e
	}
	return n, nil
}

// readPaddedBody validates a padded frame header, reads its payload and
// padding from r, checks every padding byte is zero and copies the payload
// into dst. It never reports more bytes than it copied: a dst shorter than
// the payload is ErrPacketSize, not a silent truncation.
func readPaddedBody(r io.Reader, h [PaddedHeaderBytes]byte, dst, body []byte) (int, error) {
	n, extra := int(binary.BigEndian.Uint16(h[:2])), int(binary.BigEndian.Uint16(h[2:]))
	if n == 0 || n > MaxPaddedPayload || extra > MaxPaddedPayload-n || n+extra > len(body) {
		return 0, ErrPaddedFrame
	}
	if n > len(dst) {
		return 0, ErrPacketSize
	}
	if _, e := io.ReadFull(r, body[:n+extra]); e != nil {
		return 0, e
	}
	for _, b := range body[n : n+extra] {
		if b != 0 {
			return 0, ErrPaddedFrame
		}
	}
	return copy(dst, body[:n]), nil
}
