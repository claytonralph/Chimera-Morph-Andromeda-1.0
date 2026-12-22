// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"fmt"
	"syscall"
	"testing"
	"time"
)

func TestV603AndroidIOSMessageTooLarge(t *testing.T) {
	for _, tc := range []struct {
		os   string
		code syscall.Errno
		want bool
	}{
		{"android", 90, true}, {"android", 40, false},
		{"ios", 40, true}, {"ios", 90, false},
		{"linux", 90, true}, {"darwin", 40, true},
		{"windows", 10040, true}, {"windows", 90, false},
		{"unsupported", 40, false},
	} {
		t.Run(fmt.Sprintf("%s/%d", tc.os, tc.code), func(t *testing.T) {
			if got := isMessageTooLargeOnOS(tc.os, tc.code); got != tc.want {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
}

func TestV603OneWayRecoveryViaConfirmedLocalSubmissions(t *testing.T) {
	var f Feedback
	start := time.Unix(100, 0)
	f.Observe(start, SignalLocalSendFailure)
	f.Observe(start.Add(time.Second), SignalLocalSendFailure)
	if f.Level() != 2 {
		t.Fatal("must suppress optional padding")
	}
	// Healthy local socket writes before the failure quiet period don't count.
	for i := 0; i < 500; i++ {
		f.Observe(start.Add(time.Second*2), SignalLocalSubmission)
	}
	if f.Level() != 2 {
		t.Fatal("recovery before quiet period")
	}
	// Eight independent local submissions restore half padding.
	for i := 0; i < RecoveryPackets; i++ {
		f.Observe(start.Add(time.Duration(6+i)*time.Second), SignalLocalSubmission)
	}
	if f.Level() != 1 {
		t.Fatalf("first stage: %d", f.Level())
	}
	// Another eight samples restore full padding without ANY inbound data.
	for i := 0; i < RecoveryPackets; i++ {
		f.Observe(start.Add(time.Duration(17+i)*time.Second), SignalLocalSubmission)
	}
	if f.Level() != 0 {
		t.Fatalf("second stage: %d", f.Level())
	}
}

func TestV603SubmissionPacingAndFailureReset(t *testing.T) {
	var f Feedback
	start := time.Unix(300, 0)
	f.Observe(start, SignalHandshakeRetry)
	for i := 0; i < 999; i++ {
		f.Observe(start.Add(6*time.Second), SignalLocalSubmission)
	}
	if f.Level() != 2 {
		t.Fatal("one burst caused recovery")
	}
	for i := 1; i < RecoveryPackets; i++ {
		f.Observe(start.Add(time.Duration(6+i)*time.Second), SignalLocalSubmission)
	}
	if f.Level() != 1 {
		t.Fatalf("first stage: %d", f.Level())
	}
	f.Observe(start.Add(14*time.Second), SignalLocalSendFailure)
	for i := 0; i < RecoveryPackets-1; i++ {
		f.Observe(start.Add(time.Duration(20+i)*time.Second), SignalLocalSubmission)
	}
	if f.Level() != 2 {
		t.Fatal("failure did not reset recovery evidence")
	}
	f.Observe(start.Add(27*time.Second), SignalLocalSubmission)
	if f.Level() != 1 {
		t.Fatal("fresh recovery evidence was not counted")
	}
}

func TestV603OutOfOrderLocalSubmission(t *testing.T) {
	var f Feedback
	start := time.Unix(600, 0)
	f.Observe(start, SignalHandshakeRetry)
	for i := 0; i < RecoveryPackets*2; i++ {
		f.Observe(start.Add(-time.Second), SignalLocalSubmission)
	}
	if f.Level() != 2 {
		t.Fatal("stale local submission restored padding")
	}
}
