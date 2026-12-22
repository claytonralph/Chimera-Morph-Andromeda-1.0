// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"net"
	"net/http"
	"testing"
)

type desktopCloseFailureListener struct {
	closes              int
	closeErr, acceptErr error
}

func (l *desktopCloseFailureListener) Accept() (net.Conn, error) { return nil, l.acceptErr }
func (l *desktopCloseFailureListener) Close() error              { l.closes++; return l.closeErr }
func (l *desktopCloseFailureListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345}
}
func TestDesktopHostRetainsListenerCloseFailure(t *testing.T) {
	l := &desktopCloseFailureListener{closeErr: errors.New("fixture close failure"), acceptErr: errors.New("fixture accept failure")}
	m := &shutdownManager{}
	a := &appServer{manager: m, server: &http.Server{}, shutdownDone: make(chan error, 1)}
	err := a.serveDesktopHost(l, nil, nil, nil)
	if !errors.Is(err, l.closeErr) || !errors.Is(err, l.acceptErr) || l.closes != 1 || m.disconnects != 1 {
		t.Fatalf("lost shutdown evidence: %v, closes=%d disconnects=%d", err, l.closes, m.disconnects)
	}
}
