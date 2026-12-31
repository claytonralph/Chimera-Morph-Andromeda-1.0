// SPDX-License-Identifier: Apache-2.0

//go:build linux

package awgadapter

import (
	"net/netip"
	"testing"
	"time"
)

func TestPingWithoutPrivileges(t *testing.T) {
	c, err := openPing()
	if err != nil {
		t.Skip("this system does not give ping sockets to this user:", err)
	}
	p := &autopilotProbe{target: netip.MustParseAddr("127.0.0.1"), icmp: c, ping: true, pending: map[uint16]time.Time{}}
	p.once.Do(func() {})
	go p.readICMP(c)
	defer p.close()
	for range 3 {
		p.send()
	}
	time.Sleep(100 * time.Millisecond)
	if r := p.results(); len(r) != 3 || r[0].lost {
		t.Fatal(r)
	}
}
