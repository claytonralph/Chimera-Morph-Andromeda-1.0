// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"errors"
	"net/netip"

	awgconn "github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

// carrierBind confines the encrypted VPN backend to the IPv4 loopback relay.
// Server carrier sessions have ephemeral source ports, while the client is
// restricted to the exact configured local relay endpoint. It does not
// authenticate local processes or restrict host traffic outside this bind.
type carrierBind struct {
	awgconn.Bind
	expected netip.AddrPort
	allowed  map[uint16]bool
	server   bool
}

func newCarrierBind(base awgconn.Bind, cfg CarrierConfig) awgconn.Bind {
	// Validation precedes creation. An invalid client address still fails closed.
	a, _ := netip.ParseAddrPort(cfg.Listen)
	allowed := map[uint16]bool{}
	for _, raw := range cfg.RelayPorts {
		if ep, err := netip.ParseAddrPort(raw); err == nil {
			allowed[ep.Port()] = true
		}
	}
	return &carrierBind{Bind: base, expected: a, allowed: allowed, server: cfg.Role == "server"}
}

func (b *carrierBind) allows(ep awgconn.Endpoint) bool {
	if ep == nil {
		return false
	}
	addr, err := netip.ParseAddrPort(ep.DstToString())
	if err != nil || addr.Port() == 0 || addr.Addr().Unmap() != netip.AddrFrom4([4]byte{127, 0, 0, 1}) {
		return false
	}
	if b.server {
		return true
	}
	if len(b.allowed) != 0 {
		return b.allowed[addr.Port()]
	}
	return b.expected.IsValid() && addr.Port() == b.expected.Port() && b.expected.Addr() == addr.Addr().Unmap()
}

func (b *carrierBind) ParseEndpoint(raw string) (awgconn.Endpoint, error) {
	ep, err := b.Bind.ParseEndpoint(raw)
	if err != nil {
		return nil, err
	}
	if !b.allows(ep) {
		return nil, errors.New("managed carrier refuses non-relay VPN endpoint")
	}
	return ep, nil
}

func (b *carrierBind) Send(bufs [][]byte, ep awgconn.Endpoint) error {
	if !b.allows(ep) {
		return errors.New("managed carrier refuses direct VPN send")
	}
	return b.Bind.Send(bufs, ep)
}

func (b *carrierBind) Open(port uint16) ([]awgconn.ReceiveFunc, uint16, error) {
	receivers, actual, err := b.Bind.Open(port)
	if err != nil {
		return nil, actual, err
	}
	wrapped := make([]awgconn.ReceiveFunc, len(receivers))
	for i, receive := range receivers {
		fn := receive
		wrapped[i] = func(packets [][]byte, sizes []int, eps []awgconn.Endpoint) (int, error) {
			n, e := fn(packets, sizes, eps)
			if e != nil {
				return n, e
			}
			if n < 0 || n > len(sizes) || n > len(eps) || n > len(packets) {
				return 0, errors.New("backend returned invalid managed carrier batch")
			}
			for j := 0; j < n; j++ {
				if sizes[j] != 0 && !b.allows(eps[j]) {
					// ReceiveFunc explicitly permits zero-size ignored entries.
					sizes[j] = 0
					eps[j] = nil
				}
			}
			return n, nil
		}
	}
	return wrapped, actual, nil
}
