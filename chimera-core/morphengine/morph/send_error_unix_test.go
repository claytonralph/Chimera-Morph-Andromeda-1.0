// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly || solaris || aix || android || ios

package chimeramorph

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"testing"
)

func TestV33UnixSendErrorClassification(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"no buffers", syscall.ENOBUFS, true},
		{"network unreachable", syscall.ENETUNREACH, true},
		{"host unreachable", syscall.EHOSTUNREACH, true},
		{"network down", syscall.ENETDOWN, true},
		{"connection refused", syscall.ECONNREFUSED, true},
		{"timed out", syscall.ETIMEDOUT, true},
		{"permission", syscall.EPERM, false},
		{"interrupted", syscall.EINTR, false},
		{"would block", syscall.EAGAIN, false},
		{"closed", net.ErrClosed, false},
		{"write wrapped", fmt.Errorf("outer: %w", &net.OpError{Op: "write", Err: syscall.ENETUNREACH}), true},
		{"read wrapped", &net.OpError{Op: "read", Err: syscall.ENETUNREACH}, false},
		{"deadline", os.ErrDeadlineExceeded, true},
		{"unrelated", errors.New("unrelated"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsNetworkSendFailure(tc.err); got != tc.want {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
}
