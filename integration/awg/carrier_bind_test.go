// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"net/netip"
	"testing"

	awgconn "github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

type carrierTestEndpoint struct{ a netip.AddrPort }

func (e carrierTestEndpoint) ClearSrc()           {}
func (e carrierTestEndpoint) SrcToString() string { return "" }
func (e carrierTestEndpoint) DstToString() string { return e.a.String() }
func (e carrierTestEndpoint) DstToBytes() []byte  { return nil }
func (e carrierTestEndpoint) DstIP() netip.Addr   { return e.a.Addr() }
func (e carrierTestEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }

type carrierTestBind struct {
	awgconn.Bind
	sends int
}

func (b *carrierTestBind) ParseEndpoint(s string) (awgconn.Endpoint, error) {
	a, e := netip.ParseAddrPort(s)
	if e != nil {
		return nil, e
	}
	return carrierTestEndpoint{a}, nil
}
func (b *carrierTestBind) Send(_ [][]byte, _ awgconn.Endpoint) error { b.sends++; return nil }
func (b *carrierTestBind) Open(port uint16) ([]awgconn.ReceiveFunc, uint16, error) {
	return []awgconn.ReceiveFunc{func(_ [][]byte, s []int, e []awgconn.Endpoint) (int, error) {
		e[0] = carrierTestEndpoint{netip.MustParseAddrPort("127.0.0.1:51822")}
		e[1] = carrierTestEndpoint{netip.MustParseAddrPort("192.0.2.2:51822")}
		e[2] = carrierTestEndpoint{netip.MustParseAddrPort("127.0.0.1:51823")}
		s[0], s[1], s[2] = 10, 10, 10
		return 3, nil
	}}, port, nil
}

func TestManagedCarrierBindRejectsDirectTraffic(t *testing.T) {
	for _, role := range []string{"client", "server"} {
		t.Run(role, func(t *testing.T) {
			base := &carrierTestBind{}
			b := newCarrierBind(base, CarrierConfig{Listen: "127.0.0.1:51822", Role: role})
			relay, err := b.ParseEndpoint("127.0.0.1:51822")
			if err != nil {
				t.Fatal(err)
			}
			if err := b.Send(nil, relay); err != nil {
				t.Fatal(err)
			}
			direct := carrierTestEndpoint{netip.MustParseAddrPort("192.0.2.2:51822")}
			if err := b.Send(nil, direct); err == nil || base.sends != 1 {
				t.Fatal("direct send accepted")
			}
			if _, err := b.ParseEndpoint("192.0.2.2:51822"); err == nil {
				t.Fatal("direct endpoint accepted")
			}
			fns, _, err := b.Open(51821)
			if err != nil {
				t.Fatal(err)
			}
			sizes, eps := make([]int, 3), make([]awgconn.Endpoint, 3)
			n, err := fns[0](make([][]byte, 3), sizes, eps)
			if err != nil || n != 3 || sizes[0] != 10 || sizes[1] != 0 || eps[1] != nil {
				t.Fatal("direct packet reached backend")
			}
			if role == "client" && sizes[2] != 0 {
				t.Fatal("wrong relay port accepted")
			}
			if role == "server" && sizes[2] != 10 {
				t.Fatal("server rejected loopback carrier session")
			}
		})
	}
}
