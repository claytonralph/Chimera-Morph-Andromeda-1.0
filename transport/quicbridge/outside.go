// SPDX-License-Identifier: Apache-2.0

package quicbridge

import (
	"net"

	"chimera.dev/door"
	"github.com/quic-go/quic-go"
)

// The socket of every connection to the server, see door.SetOutside.
func init() {
	quic.ChimeraNewSocket = func(s *net.UDPConn) error {
		raw, err := s.SyscallConn()
		if err != nil {
			return err
		}
		return door.OutsideControl("", "", raw)
	}
}
