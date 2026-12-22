// SPDX-License-Identifier: Apache-2.0

// Entry points the tests drive. They live in a test file so they are not
// part of the shipped binaries.

package quicbridge

import (
	"context"
	"crypto/tls"
	"errors"
	"net"

	quic "github.com/quic-go/quic-go"
)

func quicOptions() *quic.Config { return quicOptionsFor(false) }

// ListenServer is disabled to avoid trusting every certificate signed by a CA.
func ListenServer(listenAddr, upstreamAddr string, tlsConf *tls.Config) (*Server, error) {
	return nil, errors.New("QUIC server requires explicit client certificate pin; use ListenServerPinned")
}

func (s *Server) Addr() net.Addr { return s.listener.Addr() }

func (c *Client) Addr() net.Addr { return c.local.LocalAddr() }

// ValidatePrivateKeyFile validates the resolved file, including symlink targets.
// Call LoadTLSKeyPair for actual loading to eliminate check/reopen races.
func ValidatePrivateKeyFile(path string) error {
	f, err := openValidatedPrivateKey(path)
	if err != nil {
		return err
	}
	return f.Close()
}

func ListenMASQUEServerPinned(listenAddr, targetAddr string, tlsConf *tls.Config, clientSHA256 string) (*MASQUEServer, error) {
	return ListenMASQUEServerPinnedMode(listenAddr, targetAddr, tlsConf, clientSHA256, false)
}

func (s *MASQUEServer) Addr() net.Addr { return s.socket.LocalAddr() }

func DialMASQUEClient(ctx context.Context, localAddr, remoteAddr, targetAddr string, tlsConf *tls.Config) (*MASQUEClient, error) {
	return DialMASQUEClientMode(ctx, localAddr, remoteAddr, targetAddr, tlsConf, false)
}

func (c *MASQUEClient) Addr() net.Addr { return c.local.LocalAddr() }

func (s *masqueTXCounters) snapshot() MASQUETXStats {
	return MASQUETXStats{s.calls.Load(), s.accepted.Load(), s.errors.Load(), s.slow.Load(), s.totalNS.Load(), s.maxNS.Load(), s.inflight.Load()}
}

func (s *MASQUEServer) TransmitStats() MASQUETXStats { return s.txStats.snapshot() }

func (c *MASQUEClient) TransmitStats() MASQUETXStats { return c.txStats.snapshot() }
