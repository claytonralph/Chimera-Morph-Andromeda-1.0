// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"errors"
	"fmt"
	"net"
	"syscall"
	"testing"
)

// These OS-specific errno fixtures exercise the portable map in a Linux CI
// runner. Only actual platform executions can establish runtime correctness.
func TestV65PortableOversizeErrnos(t *testing.T) {
	cases := []struct {
		os    string
		errno syscall.Errno
	}{
		{"linux", 90}, {"android", 90}, {"windows", 10040},
		{"darwin", 40}, {"ios", 40}, {"freebsd", 40},
		{"openbsd", 40}, {"netbsd", 40}, {"dragonfly", 40},
	}
	for _, tc := range cases {
		t.Run(tc.os, func(t *testing.T) {
			if !isMessageTooLargeOnOS(tc.os, tc.errno) {
				t.Fatalf("missed %s errno %d", tc.os, tc.errno)
			}
			if isMessageTooLargeOnOS(tc.os, syscall.Errno(999)) {
				t.Fatal("unrelated errno accepted")
			}
		})
	}
	if isMessageTooLargeOnOS("unknown", syscall.Errno(90)) {
		t.Fatal("unknown OS should fail closed")
	}
}

func TestV65NativeOversizePreservedAcrossWrappers(t *testing.T) {
	errs := []error{
		syscall.EMSGSIZE,
		fmt.Errorf("udp send: %w", syscall.EMSGSIZE),
		&net.OpError{Op: "write", Net: "udp", Err: syscall.EMSGSIZE},
	}
	for _, err := range errs {
		if !IsMessageTooLarge(err) {
			t.Fatalf("oversize lost: %T %v", err, err)
		}
	}
	for _, err := range []error{nil, errors.New("message too large"), syscall.EINVAL} {
		if IsMessageTooLarge(err) {
			t.Fatalf("untrusted oversize: %v", err)
		}
	}
}
