// SPDX-License-Identifier: Apache-2.0

// Copyright (c) 2026 Chimera contributors
package quicbridge

import (
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"net"
	"runtime"
)

const masqueRXBatchSize = 16

// One writer owns each instance. Batch only on Linux, with a connected
// server socket or an explicitly pinned client sender. Dynamic sender mode
// keeps individual writes and checks the captured destination before each.
func masqueUDPBatch(u *net.UDPConn) func([]masqueRXPacket) (int, error) {
	var write4 *ipv4.PacketConn
	var write6 *ipv6.PacketConn
	if runtime.GOOS == "linux" {
		if u.LocalAddr().(*net.UDPAddr).IP.To4() != nil {
			write4 = ipv4.NewPacketConn(u)
		} else {
			write6 = ipv6.NewPacketConn(u)
		}
	}
	var m [masqueRXBatchSize]ipv4.Message
	var b [masqueRXBatchSize][1][]byte
	return func(p []masqueRXPacket) (int, error) {
		if len(p) == 1 || (write4 == nil && write6 == nil) {
			for i, v := range p {
				var err error
				if v.dest == nil {
					_, err = u.Write(v.data)
				} else {
					_, err = u.WriteToUDP(v.data, v.dest)
				}
				if err != nil {
					return i, err
				}
			}
			return len(p), nil
		}
		for i, v := range p {
			b[i][0] = v.data
			m[i] = ipv4.Message{Buffers: b[i][:]}
			if v.dest != nil {
				m[i].Addr = v.dest
			}
		}
		defer func() {
			for i := range p {
				m[i] = ipv4.Message{}
				b[i][0] = nil
			}
		}()
		if write4 != nil {
			return write4.WriteBatch(m[:len(p)], 0)
		}
		return write6.WriteBatch(m[:len(p)], 0)
	}
}
