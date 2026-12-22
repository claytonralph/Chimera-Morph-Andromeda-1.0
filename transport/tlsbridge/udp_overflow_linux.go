//go:build linux

// SPDX-License-Identifier: Apache-2.0
package tlsbridge

import (
	"encoding/binary"
	"errors"
	"net"
	"syscall"
)

var errUDPOverflowControlTruncated = errors.New("tlsbridge: UDP overflow control message truncated")
var errUDPOverflowControlMalformed = errors.New("tlsbridge: malformed UDP overflow control message")

func udpOverflowDelta(previous, current uint32) uint64 {
	return uint64(current - previous)
}

type udpQueueReader struct {
	conn    *net.UDPConn
	enabled bool
	oob     []byte
	last    uint32
}

// newUDPQueueReader enables Linux SO_RXQ_OVFL on the already-connected UDP
// socket. The option is observational only: failure must not prevent traffic.
func newUDPQueueReader(conn *net.UDPConn) (*udpQueueReader, bool, bool, error) {
	r := &udpQueueReader{conn: conn}
	if conn == nil {
		return r, true, false, errors.New("tlsbridge: nil UDP socket")
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return r, true, false, err
	}
	var optionErr error
	if err := raw.Control(func(fd uintptr) {
		optionErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RXQ_OVFL, 1)
	}); err != nil {
		return r, true, false, err
	}
	if optionErr != nil {
		return r, true, false, optionErr
	}
	r.enabled = true
	r.oob = make([]byte, syscall.CmsgSpace(4))
	return r, true, true, nil
}

// read returns telemetry parsing errors separately from socket read errors.
// A malformed or truncated ancillary message never drops the UDP payload.
func (r *udpQueueReader) read(buf []byte) (n int, drops uint64, telemetryErr error, readErr error) {
	if r == nil || !r.enabled {
		n, readErr = r.conn.Read(buf)
		return
	}
	var oobn, flags int
	n, oobn, flags, _, readErr = r.conn.ReadMsgUDP(buf, r.oob)
	if readErr != nil {
		return
	}
	if flags&syscall.MSG_CTRUNC != 0 {
		telemetryErr = errUDPOverflowControlTruncated
		return
	}
	if oobn == 0 {
		return
	}
	messages, err := syscall.ParseSocketControlMessage(r.oob[:oobn])
	if err != nil {
		telemetryErr = err
		return
	}
	for _, message := range messages {
		if message.Header.Level != syscall.SOL_SOCKET || message.Header.Type != syscall.SO_RXQ_OVFL {
			continue
		}
		if len(message.Data) < 4 {
			telemetryErr = errUDPOverflowControlMalformed
			return
		}
		current := binary.NativeEndian.Uint32(message.Data[:4])
		// uint32 subtraction intentionally handles the kernel counter wrapping.
		drops = udpOverflowDelta(r.last, current)
		r.last = current
		return
	}
	return
}
