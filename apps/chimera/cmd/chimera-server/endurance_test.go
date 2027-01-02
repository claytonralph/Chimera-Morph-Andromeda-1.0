// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	coreprofile "chimera.dev/configengine/profile"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestEnduranceEcho(t *testing.T) {
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan struct{})
	go func() { serveEndurancePeerStats(l, onlyLoopback, &enduranceProbeStats{}, nil); close(done) }()
	defer func() { l.Close(); <-done }()
	for _, n := range []string{strings.Repeat("a", 32), strings.Repeat("z", 32)} {
		c, e := net.Dial("tcp4", l.Addr().String())
		if e != nil {
			t.Fatal(e)
		}
		c.SetDeadline(time.Now().Add(time.Second))
		if _, e = io.WriteString(c, n); e != nil {
			t.Fatal(e)
		}
		b := make([]byte, 32)
		_, e = io.ReadFull(c, b)
		c.Close()
		if n[0] == 'a' && (e != nil || string(b) != n) {
			t.Fatal("valid nonce failed", e)
		}
		if n[0] == 'z' && e == nil {
			t.Fatal("invalid nonce accepted")
		}
	}
}

func TestEnduranceSlowPeerDoesNotBlockNextProbe(t *testing.T) {
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	stats := &enduranceProbeStats{}
	done := make(chan struct{})
	go func() { serveEndurancePeerStats(l, onlyLoopback, stats, nil); close(done) }()
	defer func() { l.Close(); <-done }()
	slow, e := net.Dial("tcp4", l.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer slow.Close()
	deadline := time.Now().Add(time.Second)
	for stats.accepted.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if stats.accepted.Load() != 1 {
		t.Fatal("slow connection not admitted")
	}
	c, e := net.Dial("tcp4", l.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	nonce := strings.Repeat("b", 32)
	if _, e = io.WriteString(c, nonce); e != nil {
		t.Fatal(e)
	}
	b := make([]byte, 32)
	if _, e = io.ReadFull(c, b); e != nil || string(b) != nonce {
		t.Fatal("second probe blocked", e)
	}
}

func TestEnduranceListenerFailureReported(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err = l.Close(); err != nil {
		t.Fatal(err)
	}
	err = serveEndurancePeerStats(l, onlyLoopback, &enduranceProbeStats{}, nil)
	if !errors.Is(err, net.ErrClosed) {
		t.Fatalf("listener exit not reported: %v", err)
	}
}

func onlyLoopback(a netip.Addr) bool { return a == netip.MustParseAddr("127.0.0.1") }

func TestEnduranceAdmitsEnrolledDevicesOnly(t *testing.T) {
	cfg := coreprofile.Config{Peers: []coreprofile.PeerConfig{
		{AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.203.71.2/32")}},
		{AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.203.71.3/32")}},
	}}
	ok := enrolledPeer(cfg)
	for _, a := range []string{"10.203.71.2", "10.203.71.3"} {
		if !ok(netip.MustParseAddr(a)) {
			t.Fatal("enrolled device refused:", a)
		}
	}
	if ok(netip.MustParseAddr("10.203.71.9")) || ok(netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("unknown address admitted")
	}
}
