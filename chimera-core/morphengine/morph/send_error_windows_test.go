// SPDX-License-Identifier: Apache-2.0

//go:build windows

package chimeramorph

import (
	"fmt"
	"net"
	"syscall"
	"testing"
)

func TestV33WindowsRawWinRingErrors(t *testing.T) {
	for _, code := range []syscall.Errno{10050, 10051, 10055, 10060, 10061, 10065} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			if !IsNetworkSendFailure(code) {
				t.Fatalf("raw WSA error %d not recognized", code)
			}
			if !IsNetworkSendFailure(&net.OpError{Op: "write", Err: code}) {
				t.Fatalf("wrapped WSA error %d not recognized", code)
			}
			if IsNetworkSendFailure(&net.OpError{Op: "read", Err: code}) {
				t.Fatalf("read WSA error %d incorrectly recognized", code)
			}
		})
	}
	for _, code := range []syscall.Errno{10013, 10035, 10004} {
		if IsNetworkSendFailure(code) {
			t.Fatalf("benign/config WSA error %d recognized", code)
		}
	}
}
