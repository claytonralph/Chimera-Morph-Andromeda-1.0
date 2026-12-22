// SPDX-License-Identifier: Apache-2.0

package quicbridge

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"testing"
	"time"

	quic "github.com/quic-go/quic-go"
)

type v11148MTUSender struct {
	max    int
	frames [][]byte
	errors int
}

func (s *v11148MTUSender) SendDatagram(b []byte) error {
	if len(b) > s.max {
		s.errors++
		return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: int64(s.max)}
	}
	s.frames = append(s.frames, append([]byte(nil), b...))
	return nil
}
func TestV11148AdaptiveMTUShrinkAndReassembly(t *testing.T) {
	for _, mtu := range []int{1101, 1000, 900, 700, 512, 280} {
		for _, size := range []int{1, 1099, 1100, 1101, 1500, 2048, 4096} {
			send := &v11148MTUSender{max: mtu}
			msg := bytes.Repeat([]byte{byte(size), 0x5a}, (size+1)/2)[:size]
			if err := sendMASQUEAdaptive(send, msg); err != nil {
				t.Fatalf("mtu=%d size=%d: %v", mtu, size, err)
			}
			if mtu < MaxWirePacket+1 && size+masqueAdaptiveHeader+1 > mtu && send.errors == 0 {
				t.Fatalf("no MTU retry size=%d mtu=%d", size, mtu)
			}
			var recv masqueAdaptiveAssembler
			var got []byte
			completions := 0
			// Shuffle the order of fragments by reversing them. Old partial nonces
			// remain incomplete and can never assemble with the new nonce.
			for i := len(send.frames) - 1; i >= 0; i-- {
				raw, ok := parseContextDatagram(send.frames[i])
				if !ok {
					t.Fatal("wire limit")
				}
				data, complete, err := recv.accept(raw, time.Now())
				if err != nil {
					t.Fatal(err)
				}
				if complete {
					got = data
					completions++
				}
			}
			if completions != 1 || !bytes.Equal(msg, got) {
				t.Fatalf("bad completion mtu=%d size=%d got=%d complete=%d", mtu, size, len(got), completions)
			}
		}
	}
}
func TestV11148AdaptiveInvalidAndBounded(t *testing.T) {
	var a masqueAdaptiveAssembler
	var s v11148MTUSender
	s.max = 1101
	if err := sendMASQUEAdaptive(&s, make([]byte, 4097)); err == nil || len(s.frames) != 0 {
		t.Fatal("oversize accepted")
	}
	if err := sendMASQUEAdaptive(&v11148MTUSender{max: 64}, make([]byte, 4096)); err == nil {
		t.Fatal("impossible MTU accepted")
	}
	if err := sendMASQUEAdaptive(&s, make([]byte, 4096)); err != nil {
		t.Fatal(err)
	}
	raw, _ := parseContextDatagram(s.frames[0])
	now := time.Now()
	if _, ok, err := a.accept(raw, now); err != nil || ok {
		t.Fatal("first chunk", err)
	}
	if _, ok, err := a.accept(raw, now); err == nil || ok {
		t.Fatal("overlap accepted")
	}
	bad := append([]byte(nil), raw...)
	bad[13] = 1
	if _, ok, err := a.accept(bad, now); err == nil || ok {
		t.Fatal("reserved accepted")
	}
	bad = append([]byte(nil), raw...)
	binary.BigEndian.PutUint16(bad[11:13], 0)
	if _, ok, err := a.accept(bad, now); err == nil || ok {
		t.Fatal("zero total accepted")
	}
	bad = append([]byte(nil), raw...)
	binary.BigEndian.PutUint16(bad[9:11], 4095)
	if _, ok, err := a.accept(bad, now); err == nil || ok {
		t.Fatal("out of bounds accepted")
	}
	for _, b := range [][]byte{{}, {masqueAdaptiveTag}, bytes.Repeat([]byte{masqueAdaptiveTag}, MaxWirePacket+1)} {
		if _, ok, err := a.accept(b, now); err == nil || ok {
			t.Fatal("invalid fragment accepted")
		}
	}
	// One entry cannot be revived by a clock jump or expired packet fragment.
	if _, ok, err := a.accept(raw, now.Add(masquePendingLife+time.Second)); err != nil || ok {
		t.Fatal("expired state not rejected", err)
	}
	if len(a.pending) > masquePendingMax {
		t.Fatal("unbounded pending")
	}
}
func TestV11148CapabilityCannotDowngrade(t *testing.T) {
	headers := http.Header{}
	if !masqueCapabilityMatchesMode(headers, false, false) || masqueCapabilityMatchesMode(headers, true, true) {
		t.Fatal("legacy")
	}
	headers.Set(masqueLargeHeader, masqueAdaptiveValue)
	if !masqueCapabilityMatchesMode(headers, true, true) || masqueCapabilityMatchesMode(headers, true, false) || masqueCapabilityMatchesMode(headers, false, false) {
		t.Fatal("v3 downgrade")
	}
	headers.Add(masqueLargeHeader, masqueAdaptiveValue)
	if masqueCapabilityMatchesMode(headers, true, true) {
		t.Fatal("duplicate accepted")
	}
	headers.Set(masqueLargeHeader, masqueLargeValue)
	if !masqueCapabilityMatchesMode(headers, true, false) || masqueCapabilityMatchesMode(headers, true, true) {
		t.Fatal("v2 mismatch")
	}
}

func TestV11148BudgetLearnsWithinConnection(t *testing.T) {
	s := &v11148MTUSender{max: 610}
	budget := MaxWirePacket + 1
	initialErrors := 0
	for i := 0; i < 2; i++ {
		if err := sendMASQUEAdaptiveBudget(s, make([]byte, 4096), &budget); err != nil {
			t.Fatal(err)
		}
		if budget > 610 || budget < masqueAdaptiveMinWire {
			t.Fatalf("budget=%d", budget)
		}
		failed := s.errors
		if i == 0 && failed == 0 {
			t.Fatal("no simulated MTU reduction")
		}
		if i == 1 && failed != initialErrors {
			t.Fatal("budget not cached")
		}
		initialErrors = s.errors
	}
	s.max = 400 // a mid-session MTU contraction triggers another bounded retry
	if err := sendMASQUEAdaptiveBudget(s, make([]byte, 1800), &budget); err != nil {
		t.Fatal(err)
	}
	if budget > 400 {
		t.Fatalf("stale budget=%d", budget)
	}
}

func FuzzV11148AdaptiveAuthenticatedParser(f *testing.F) {
	f.Add([]byte{masqueAdaptiveTag})
	f.Add(make([]byte, masqueAdaptiveHeader+1))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > MaxWirePacket+1 {
			return
		}
		var a masqueAdaptiveAssembler
		out, complete, err := a.accept(raw, time.Now())
		if complete && (err != nil || len(out) == 0 || len(out) > MASQUELargePacket) {
			t.Fatal("parser accepted invalid length")
		}
		if len(a.pending) > masquePendingMax {
			t.Fatal("unbounded pending")
		}
	})
}

func TestV11148HTTP3EndToEndV3(t *testing.T) {
	ct, st := masqueTestTLS(t)
	echo := startLargeHTTP3Echo(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pin := fmt.Sprintf("%x", sha256.Sum256(ct.Certificates[0].Certificate[0]))
	server, err := ListenMASQUEServerPinnedAdaptive("127.0.0.1:0", echo.LocalAddr().String(), st, pin, false, true)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() { _ = server.Serve(ctx) }()
	dialCtx, done := context.WithTimeout(ctx, 5*time.Second)
	defer done()
	if other, err := DialMASQUEClientMode(dialCtx, "127.0.0.1:0", server.Addr().String(), echo.LocalAddr().String(), ct, true); err == nil {
		other.Close()
		t.Fatal("v2 accepted by v3 server")
	}
	if other, err := DialMASQUEClient(dialCtx, "127.0.0.1:0", server.Addr().String(), echo.LocalAddr().String(), ct); err == nil {
		other.Close()
		t.Fatal("v1 accepted by v3 server")
	}
	client, err := DialMASQUEClientAdaptive(dialCtx, "127.0.0.1:0", server.Addr().String(), echo.LocalAddr().String(), ct, false, true)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	go func() { _ = client.Serve(ctx) }()
	local, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	for _, size := range []int{1, 1100, 1101, 1536, 2048, 4096} {
		msg := bytes.Repeat([]byte{0x41, byte(size)}, (size+1)/2)[:size]
		if _, err := local.WriteToUDP(msg, client.Addr().(*net.UDPAddr)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 4097)
		_ = local.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, _, err := local.ReadFromUDP(buf)
		if err != nil || n != size || !bytes.Equal(buf[:n], msg) {
			t.Fatalf("v3 size=%d got=%d err=%v", size, n, err)
		}
	}
}
