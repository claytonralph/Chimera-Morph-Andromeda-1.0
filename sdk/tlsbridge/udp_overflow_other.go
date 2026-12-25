//go:build !linux

// SPDX-License-Identifier: Apache-2.0
package tlsbridge

import (
	"net"
)

type udpQueueReader struct{ conn *net.UDPConn }

// SO_RXQ_OVFL is Linux-specific. Other platforms retain normal UDP reads and
// explicitly report that kernel receive-queue telemetry is unavailable.
func newUDPQueueReader(conn *net.UDPConn) (*udpQueueReader, bool, bool, error) {
	return &udpQueueReader{conn: conn}, false, false, nil
}

func (r *udpQueueReader) read(buf []byte) (n int, drops uint64, telemetryErr error, readErr error) {
	n, readErr = r.conn.Read(buf)
	return
}
