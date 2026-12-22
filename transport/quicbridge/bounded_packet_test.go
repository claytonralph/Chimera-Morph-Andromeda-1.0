// SPDX-License-Identifier: Apache-2.0

package quicbridge

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"testing/iotest"
	"time"

	quic "github.com/quic-go/quic-go"
)

type r21ErrorReader struct{ err error }

func (r r21ErrorReader) Read(p []byte) (int, error) { p[0] = 7; return 1, r.err }

type r21NoProgress struct{}

func (r21NoProgress) Read([]byte) (int, error) { return 0, nil }

func TestR21BoundedPacket(t *testing.T) {
	buf := make([]byte, MaxStreamPacket+1)
	for _, size := range []int{0, 1, 1101, 1420, 4095, 4096, 4097, 8192, 1, 1420} {
		p := bytes.Repeat([]byte{byte(size % 251)}, size)
		for _, r := range []io.Reader{bytes.NewReader(p), iotest.OneByteReader(bytes.NewReader(p)), iotest.DataErrReader(bytes.NewReader(p))} {
			n, err := readBoundedPacket(r, buf)
			want := min(size, len(buf))
			if err != nil || n != want || !bytes.Equal(p[:want], buf[:n]) {
				t.Fatalf("size=%d n=%d err=%v", size, n, err)
			}
		}
	}
	for _, err := range []error{io.ErrUnexpectedEOF, errors.New("reset")} {
		if _, got := readBoundedPacket(r21ErrorReader{err}, buf); !errors.Is(got, err) {
			t.Fatalf("accepted incomplete stream: %v", got)
		}
	}
	if _, err := readBoundedPacket(r21NoProgress{}, buf); !errors.Is(err, io.ErrNoProgress) {
		t.Fatalf("no progress: %v", err)
	}
}

func BenchmarkR21PacketRead(b *testing.B) {
	p := make([]byte, 1420)
	b.Run("legacy", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			v, err := io.ReadAll(io.LimitReader(bytes.NewReader(p), MaxStreamPacket+1))
			if err != nil || len(v) != len(p) {
				b.Fatal(err)
			}
		}
	})
	b.Run("reused", func(b *testing.B) {
		buf := make([]byte, MaxStreamPacket+1)
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			n, err := readBoundedPacket(bytes.NewReader(p), buf)
			if err != nil || n != len(p) {
				b.Fatal(err)
			}
		}
	})
}

// The bridge is allowed to reuse its UDP input buffer only because the pinned
// dependency owns a copy when SendDatagram returns. Detect ownership regressions.
func TestR21DatagramInputOwnership(t *testing.T) {
	ct, st := testTLS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	listener, err := quic.ListenAddr("127.0.0.1:0", st, quicOptions())
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := quic.DialAddr(ctx, listener.Addr().String(), ct, quicOptions())
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseWithError(0, "done")
	server, err := listener.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer server.CloseWithError(0, "done")
	p := bytes.Repeat([]byte{0x51}, 256)
	expected := bytes.Clone(p)
	if err := sendPacket(client, p); err != nil {
		t.Fatal(err)
	}
	for i := range p {
		p[i] = 0x72
	}
	received, err := server.ReceiveDatagram(ctx)
	if err != nil || !bytes.Equal(received, expected) {
		t.Fatalf("datagram lost original ownership: %v", err)
	}
}
