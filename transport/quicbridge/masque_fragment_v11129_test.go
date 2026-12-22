// SPDX-License-Identifier: Apache-2.0

package quicbridge

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"net"
	"testing"
	"time"
)

type masqueFakeSender struct{ frames [][]byte }

func (f *masqueFakeSender) SendDatagram(b []byte) error {
	f.frames = append(f.frames, append([]byte(nil), b...))
	return nil
}
func TestV11129HTTP3FragmentBoundariesAndInvalid(t *testing.T) {
	for _, size := range []int{1, 1099, 1100, 1101, 1500, 2048, 4096} {
		b := bytes.Repeat([]byte{byte(size), 0x42}, (size+1)/2)[:size]
		var send masqueFakeSender
		if err := sendMASQUEData(&send, b, true); err != nil {
			t.Fatal(err)
		}
		var a masqueAssembler
		var got []byte
		for i := len(send.frames) - 1; i >= 0; i-- { // reverse to exercise order-independence
			p, ok := parseContextDatagram(send.frames[i])
			if !ok {
				t.Fatalf("wire bound size=%d frame=%d", size, i)
			}
			d, complete, err := a.accept(p, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if complete {
				got = d
			}
		}
		if !bytes.Equal(b, got) {
			t.Fatalf("reassembled size=%d got=%d", size, len(got))
		}
	}
	for _, size := range []int{0, 4097, 8192} {
		var send masqueFakeSender
		err := sendMASQUEData(&send, make([]byte, size), true)
		if size > 4096 && err == nil {
			t.Fatal("oversize accepted")
		}
		if size > 4096 && len(send.frames) != 0 {
			t.Fatal("oversize emitted partial frames")
		}
	}
	var a masqueAssembler
	for _, bad := range [][]byte{{}, {0xa0}, {0xa1, 0x00}, bytes.Repeat([]byte{0xa1}, 1101)} {
		if _, complete, err := a.accept(bad, time.Now()); err == nil || complete {
			t.Fatal("malformed fragment accepted")
		}
	}
	var send masqueFakeSender
	if err := sendMASQUEData(&send, make([]byte, 4096), true); err != nil {
		t.Fatal(err)
	}
	first, _ := parseContextDatagram(send.frames[0])
	second, _ := parseContextDatagram(send.frames[1])
	now := time.Now()
	if _, complete, err := a.accept(first, now); err != nil || complete {
		t.Fatal("invalid first fragment")
	}
	if _, complete, err := a.accept(first, now); err == nil || complete {
		t.Fatal("duplicate fragment accepted")
	}
	if _, complete, err := a.accept(second, now.Add(3*time.Second)); err != nil || complete {
		t.Fatal("stale fragment improperly accepted as complete")
	}
}

func TestV11129HTTP3LargeEndToEndAndNegotiation(t *testing.T) {
	ct, st := masqueTestTLS(t)
	echo := startLargeHTTP3Echo(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pin := fmt.Sprintf("%x", sha256.Sum256(ct.Certificates[0].Certificate[0]))
	s, err := ListenMASQUEServerPinnedMode("127.0.0.1:0", echo.LocalAddr().String(), st, pin, true)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	go func() { _ = s.Serve(ctx) }()
	handshakeCtx, done := context.WithTimeout(ctx, 5*time.Second)
	defer done()
	if wrong, e := DialMASQUEClient(handshakeCtx, "127.0.0.1:0", s.Addr().String(), echo.LocalAddr().String(), ct); e == nil {
		wrong.Close()
		t.Fatal("legacy client silently connected to large-only server")
	}
	c, err := DialMASQUEClientMode(handshakeCtx, "127.0.0.1:0", s.Addr().String(), echo.LocalAddr().String(), ct, true)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	go func() { _ = c.Serve(ctx) }()
	local, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	for _, size := range []int{1, 850, 1099, 1100, 1500, 2048, 4096, 1101, 4096} {
		msg := bytes.Repeat([]byte{0xbe, byte(size)}, (size+1)/2)[:size]
		if _, err := local.WriteToUDP(msg, c.Addr().(*net.UDPAddr)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, MASQUELargePacket+1)
		_ = local.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, _, err := local.ReadFromUDP(buf)
		if err != nil || n != size || !bytes.Equal(buf[:n], msg) {
			t.Fatalf("HTTP/3 large roundtrip %d got %d: %v", size, n, err)
		}
	}
	// The inverse mismatch must also refuse, never transparently revert to v1.
	legacy, e := ListenMASQUEServerPinnedMode("127.0.0.1:0", echo.LocalAddr().String(), st, pin, false)
	if e != nil {
		t.Fatal(e)
	}
	defer legacy.Close()
	go func() { _ = legacy.Serve(ctx) }()
	mismatchCtx, mismatchStop := context.WithTimeout(ctx, 3*time.Second)
	defer mismatchStop()
	if wrong, e := DialMASQUEClientMode(mismatchCtx, "127.0.0.1:0", legacy.Addr().String(), echo.LocalAddr().String(), ct, true); e == nil {
		wrong.Close()
		t.Fatal("large client silently connected to legacy server")
	}
	if s.OversizeDrops() != 0 || c.OversizeDrops() != 0 {
		t.Fatalf("spurious oversize drops server=%d client=%d", s.OversizeDrops(), c.OversizeDrops())
	}
}
