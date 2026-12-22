// SPDX-License-Identifier: Apache-2.0

//go:build linux

package awgadapter

import (
	"net"
	"net/netip"
	"testing"
	"time"

	awgconn "github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

// A server with several addresses must answer from the address a device
// reached it on. The backend's bind records that address from each
// datagram's control data; with UDP receive offload it splits batches, and
// the split must keep the control data (prepare_awg.py hook R20). Otherwise
// the reply leaves from whichever address the kernel picks, and a device on a
// spare address is pulled back to the blocked one.
func TestBackendRepliesFromTheAddressItWasReached(t *testing.T) {
	bind := awgconn.NewStdNetBind()
	fns, port, err := bind.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer bind.Close()
	dev, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	// 127.0.0.2 is a second local address of the loopback interface, not
	// the address the kernel would choose to reach 127.0.0.1.
	reached := netip.AddrFrom4([4]byte{127, 0, 0, 2})
	got := make(chan awgconn.Endpoint, 1)
	for _, fn := range fns {
		go func(fn awgconn.ReceiveFunc) {
			n := bind.BatchSize()
			bufs, sizes, eps := make([][]byte, n), make([]int, n), make([]awgconn.Endpoint, n)
			for i := range bufs {
				bufs[i] = make([]byte, 1500)
			}
			for {
				k, err := fn(bufs, sizes, eps)
				if err != nil {
					return
				}
				for i := 0; i < k; i++ {
					if sizes[i] > 0 {
						select {
						case got <- eps[i]:
						default:
						}
					}
				}
			}
		}(fn)
	}
	if _, err := dev.WriteToUDPAddrPort([]byte("hello"), netip.AddrPortFrom(reached, port)); err != nil {
		t.Fatal(err)
	}
	var ep awgconn.Endpoint
	select {
	case ep = <-got:
	case <-time.After(3 * time.Second):
		t.Fatal("datagram not received")
	}
	if src := ep.SrcIP(); src != reached {
		t.Fatalf("bind recorded %v as the address it was reached on, want %v", src, reached)
	}
	if err := bind.Send([][]byte{[]byte("reply")}, ep); err != nil {
		t.Fatal(err)
	}
	dev.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 64)
	n, from, err := dev.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatal(err)
	}
	if string(buf[:n]) != "reply" || from.Addr() != reached {
		t.Fatalf("reply %q came from %v, want it from %v", buf[:n], from, reached)
	}
}
