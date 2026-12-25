//go:build linux

// SPDX-License-Identifier: Apache-2.0
package tlsbridge

import (
	"net"
	"syscall"
	"testing"
	"time"
)

func setReceiveBuffer(t *testing.T, conn *net.UDPConn, size int) {
	t.Helper()
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var setErr error
	if err := raw.Control(func(fd uintptr) {
		setErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, size)
	}); err != nil {
		t.Fatal(err)
	}
	if setErr != nil {
		t.Fatal(setErr)
	}
}

func TestUDPQueueOverflowReportsKernelDrops(t *testing.T) {
	backend, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	receiver, err := net.DialUDP("udp4", nil, backend.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	setReceiveBuffer(t, receiver, 4096)

	reader, supported, enabled, err := newUDPQueueReader(receiver)
	if err != nil {
		t.Fatal(err)
	}
	if !supported || !enabled {
		t.Fatalf("Linux overflow telemetry not enabled: supported=%v enabled=%v", supported, enabled)
	}

	payload := make([]byte, 256)
	for i := 0; i < 2048; i++ {
		payload[0] = byte(i)
		if _, err := backend.WriteToUDP(payload, receiver.LocalAddr().(*net.UDPAddr)); err != nil {
			t.Fatalf("send burst packet %d: %v", i, err)
		}
	}

	buf := make([]byte, 512)
	// Drain packets queued before the overflow occurred. Linux attaches the
	// cumulative drop counter to subsequently received packets, not retroactively
	// to datagrams already waiting in the socket queue.
	if err := receiver.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	for {
		_, _, telemetryErr, readErr := reader.read(buf)
		if readErr != nil {
			if ne, ok := readErr.(net.Error); ok && ne.Timeout() {
				break
			}
			t.Fatal(readErr)
		}
		if telemetryErr != nil {
			t.Fatal(telemetryErr)
		}
	}
	marker := []byte("overflow-counter-marker")
	if _, err := backend.WriteToUDP(marker, receiver.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
	if err := receiver.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	n, drops, telemetryErr, readErr := reader.read(buf)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if telemetryErr != nil {
		t.Fatal(telemetryErr)
	}
	if string(buf[:n]) != string(marker) {
		t.Fatalf("received marker %q, want %q", buf[:n], marker)
	}
	if drops == 0 {
		t.Fatal("SO_RXQ_OVFL did not report the deliberately overflowed receive queue")
	}
}

func TestUDPQueueOverflowCounterWrapIsUnsigned(t *testing.T) {
	previous := uint32(^uint32(0) - 1)
	current := uint32(1)
	if got := udpOverflowDelta(previous, current); got != 3 {
		t.Fatalf("wrap-safe delta = %d, want 3", got)
	}
}
