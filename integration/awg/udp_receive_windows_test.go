// SPDX-License-Identifier: Apache-2.0

//go:build windows

package awgadapter

import (
	"bytes"
	"net"
	"testing"
	"time"

	awgconn "github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

// Send to a closed local UDP port before a relay is listening, as happens
// during managed carrier startup. Winsock can report the resulting ICMP
// port-unreachable through the next RIO receive completion. A later valid
// datagram must still arrive on the same bound socket, without a rebind.
func TestWindowsBindSurvivesUDPPortUnreachable(t *testing.T) {
	b := awgconn.NewDefaultBind()
	receivers, port, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if len(receivers) == 0 || port == 0 {
		t.Fatal("missing bound receiver")
	}
	closedPort := labUDPPort(t)
	for closedPort == int(port) {
		closedPort = labUDPPort(t)
	}
	ep, err := b.ParseEndpoint(labAddr(closedPort))
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		payload []byte
		err     error
	}
	done := make(chan result, 1)
	go func() {
		n := b.BatchSize()
		bufs := make([][]byte, n)
		for i := range bufs {
			bufs[i] = make([]byte, 2048)
		}
		sizes := make([]int, n)
		endpoints := make([]awgconn.Endpoint, n)
		count, e := receivers[0](bufs, sizes, endpoints)
		if e != nil {
			done <- result{err: e}
			return
		}
		if count < 1 || sizes[0] == 0 {
			done <- result{}
			return
		}
		done <- result{payload: bytes.Clone(bufs[0][:sizes[0]])}
	}()
	for i := 0; i < 3; i++ {
		if err := b.Send([][]byte{[]byte("closed-relay")}, ep); err != nil {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	sender, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	want := []byte("valid-after-unreachable")
	if _, err := sender.Write(want); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-done:
		if got.err != nil || !bytes.Equal(got.payload, want) {
			t.Fatalf("receive lost after closed relay: %q, %v", got.payload, got.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("valid datagram not received after closed relay")
	}
}
