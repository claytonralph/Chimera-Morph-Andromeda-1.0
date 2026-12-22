// SPDX-License-Identifier: Apache-2.0

package sessionlifecycle

import (
	"errors"
	"net"
	"testing"
)

// A synthetic loopback listener with a deterministic shutdown failure.
type closeFailureListener struct {
	closes    int
	closeErr  error
	acceptErr error
}

func (l *closeFailureListener) Accept() (net.Conn, error) { return nil, l.acceptErr }
func (l *closeFailureListener) Close() error              { l.closes++; return l.closeErr }
func (l *closeFailureListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345}
}

func TestTrackedLocalListenerSharesClosureResult(t *testing.T) {
	l := &closeFailureListener{closeErr: errors.New("fixture close failure")}
	owner := TrackLocalListener(l)
	if TrackLocalListener(owner) != owner {
		t.Fatal("tracking created a second owner")
	}
	results := make(chan error, 16)
	for i := 0; i < cap(results); i++ {
		go func() { results <- owner.Close() }()
	}
	for i := 0; i < cap(results); i++ {
		if err := <-results; !errors.Is(err, l.closeErr) {
			t.Fatalf("closure receipt lost: %v", err)
		}
	}
	if l.closes != 1 {
		t.Fatalf("underlying listener closed %d times", l.closes)
	}
}
