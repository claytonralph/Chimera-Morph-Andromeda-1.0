// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestPathControllerConservativeBackoff(t *testing.T) {
	var p PathController
	if got := p.Clamp(1452); got != 1452 {
		t.Fatalf("initial=%d", got)
	}
	if !p.ObserveTooLarge(1452) {
		t.Fatal("first failure not recorded")
	}
	if got := p.Clamp(1452); got != 1420 {
		t.Fatalf("clamp=%d", got)
	}
	if got := p.Clamp(1400); got != 1400 {
		t.Fatalf("cannot raise configured limit: %d", got)
	}
	if p.ObserveTooLarge(1452) {
		t.Fatal("unverified repeat must not ratchet within cooldown")
	}
	if got := p.Clamp(1452); got != 1420 {
		t.Fatalf("second clamp=%d", got)
	}
	ceiling, count := p.Snapshot()
	if ceiling != 1420 || count != 1 {
		t.Fatalf("snapshot=%d,%d", ceiling, count)
	}
	p.Reset()
	ceiling, count = p.Snapshot()
	if ceiling != 0 || count != 0 {
		t.Fatalf("reset=%d,%d", ceiling, count)
	}
}
func TestPathControllerRejectsInvalidAndNeverIncreases(t *testing.T) {
	var p PathController
	if p.ObserveTooLarge(0) || p.ObserveTooLarge(-1) {
		t.Fatal("invalid accepted")
	}
	for _, value := range []int{3000, 2200, 1700, 1560, 1000, 2, 1, 1} {
		p.ObserveTooLarge(value)
		before, _ := p.Snapshot()
		if got := p.Clamp(10000); got != before {
			t.Fatalf("clamp=%d snapshot=%d", got, before)
		}
	}
	got, _ := p.Snapshot()
	if got < 1 {
		t.Fatalf("underflowed=%d", got)
	}
	if p.Clamp(-2) != 0 {
		t.Fatal("invalid configured ceiling must disable optional allowance")
	}
}
func TestMessageTooLargeClassification(t *testing.T) {
	var large syscall.Errno
	switch runtime.GOOS {
	case "linux":
		large = 90
	case "windows":
		large = 10040
	case "darwin", "freebsd", "openbsd", "netbsd", "dragonfly":
		large = 40
	default:
		t.Skip("unsupported OS")
	}
	if !IsMessageTooLarge(fmt.Errorf("wrapped: %w", large)) {
		t.Fatal("missed wrapped message too large")
	}
	if IsMessageTooLarge(errors.New("message too large")) {
		t.Fatal("must require OS errno")
	}
	if IsMessageTooLarge(syscall.Errno(1)) {
		t.Fatal("misclassified permission error")
	}
}
func TestPathControllerConcurrent(t *testing.T) {
	var p PathController
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 5000; j++ {
				p.Clamp(1452)
				if j%11 == 0 {
					p.ObserveTooLarge(1400 + i + j%3)
				}
			}
		}(i)
	}
	wg.Wait()
	got, _ := p.Snapshot()
	if got <= 0 || got > 1452 {
		t.Fatalf("invalid limit %d", got)
	}
}

func TestV612SpoofedOversizeCannotPoisonPathForever(t *testing.T) {
	var p PathController
	t0 := time.Unix(1000, 0)
	if !p.ObserveTooLargeAt(t0, 1452) || p.ClampAt(t0, 1452) != 1420 {
		t.Fatal("initial conservative backoff failed")
	}
	if got := p.ClampAt(t0.Add(PathRecoveryQuietPeriod-time.Nanosecond), 1452); got != 1420 {
		t.Fatalf("premature probe: %d", got)
	}
	if got := p.ClampAt(t0.Add(PathRecoveryQuietPeriod), 1452); got != 1452 {
		t.Fatalf("first bounded probe should restore configured ceiling: %d", got)
	}
	if got, count := p.Snapshot(); got != 0 || count != 1 {
		t.Fatalf("unexpected recovery snapshot: %d, %d", got, count)
	}
}

func TestV612PathProbeOneStepPerOpportunity(t *testing.T) {
	var p PathController
	t0 := time.Unix(1000, 0)
	if !p.ObserveTooLargeAt(t0, 1400) {
		t.Fatal("initial reduction expected")
	}
	for i := 1; i < 8; i++ {
		if p.ObserveTooLargeAt(t0.Add(time.Duration(i)*time.Second), 1400) {
			t.Fatal("unverified repeat bypassed cooldown")
		}
	}
	before, _ := p.Snapshot()
	ready := t0.Add(PathRecoveryQuietPeriod)
	if got := p.ClampAt(ready, 1452); got != before+PathRecoveryProbeStep {
		t.Fatalf("first probe %d", got)
	}
	if got := p.ClampAt(ready, 1452); got != before+PathRecoveryProbeStep {
		t.Fatalf("duplicate probe %d", got)
	}
	if got := p.ClampAt(ready.Add(PathRecoveryProbeInterval-time.Nanosecond), 1452); got != before+PathRecoveryProbeStep {
		t.Fatalf("early probe %d", got)
	}
	if got := p.ClampAt(ready.Add(PathRecoveryProbeInterval), 1452); got != before+2*PathRecoveryProbeStep {
		t.Fatalf("second probe %d", got)
	}
	if got := p.ClampAt(ready.Add(PathRecoveryProbeInterval+time.Second), 1100); got != 1100 {
		t.Fatalf("configured ceiling exceeded %d", got)
	}
}

func TestV612RepeatedOversizeCannotRestartPathQuietPeriod(t *testing.T) {
	var p PathController
	t0 := time.Unix(1000, 0)
	p.ObserveTooLargeAt(t0, 1400)
	before := p.ClampAt(t0, 1452)
	if p.ObserveTooLargeAt(t0.Add(5*time.Minute), 1452) {
		t.Fatal("repeat wrongly accepted")
	}
	if got := p.ClampAt(t0.Add(5*time.Minute), 1452); got != before {
		t.Fatalf("repeat changed clamp: %d", got)
	}
	if got := p.ClampAt(t0.Add(PathRecoveryQuietPeriod), 1452); got != before+PathRecoveryProbeStep {
		t.Fatalf("repeat blocked recovery: %d", got)
	}
}

func TestV612StalePathObservationDoesNotDelayRecovery(t *testing.T) {
	var p PathController
	t0 := time.Unix(1000, 0)
	p.ObserveTooLargeAt(t0.Add(time.Minute), 1452)
	if p.ObserveTooLargeAt(t0, 1452) {
		t.Fatal("stale error reduced path ceiling")
	}
	if got := p.ClampAt(t0.Add(time.Minute+PathRecoveryQuietPeriod), 1452); got != 1452 {
		t.Fatalf("stale error extended recovery: %d", got)
	}
}
