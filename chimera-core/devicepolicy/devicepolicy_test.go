// SPDX-License-Identifier: Apache-2.0

package devicepolicy

import (
	"bytes"
	"math"
	"strings"
	"testing"
	"time"
)

func TestPoolAndFailover(t *testing.T) {
	if _, err := ParseEndpointPool("127.0.0.1:3,127.0.0.1:3", 8); err == nil {
		t.Fatal("duplicate")
	}
	if _, err := ParseEndpointPool("224.0.0.1:3", 8); err == nil {
		t.Fatal("multicast")
	}
	pool := []string{"192.0.2.1:100", "192.0.2.1:101", "192.0.2.1:102", "198.51.100.2:100"}
	if i := PreferredFailoverCandidate(pool, 0, pool[0]); i != 3 {
		t.Fatalf("alternate IP %d", i)
	}
	if i := CrossIPRetryCandidate(pool, 0, pool[0]); i != 3 {
		t.Fatalf("retry IP %d", i)
	}
	if !PoolHasSameIPPorts(pool) || !PoolHasDifferentIP(pool) {
		t.Fatal("pool categories")
	}
}
func TestMobilityBoundaries(t *testing.T) {
	if _, err := RandomIndex(nil, bytes.NewReader(nil)); err == nil {
		t.Fatal("empty indices")
	}
	if _, err := RandomIndex([]int{1, 2}, strings.NewReader("")); err == nil {
		t.Fatal("entropy fail open")
	}
	if _, err := Jitter(time.Second, strings.NewReader("")); err == nil {
		t.Fatal("entropy fail open")
	}
	if !MobilityTerminal(MobilityTimedOut) || MobilityTerminal(MobilityConfirmed) {
		t.Fatal("terminal states")
	}
}

// V11.212: a stale cursor must never index a negative slice position.
func TestV11212CrossIPRetryInvalidCursor(t *testing.T) {
	pool := []string{"192.0.2.1:100", "198.51.100.2:100"}
	for _, selected := range []int{-100, -2, 2, math.MaxInt, math.MinInt} {
		if got := CrossIPRetryCandidate(pool, selected, pool[0]); got != 1 {
			t.Fatalf("selected %d: expected alternate IP at 1, got %d", selected, got)
		}
	}
}

// V11.212: jitter must never wrap to a negative timer interval.
func TestV11212JitterOverflow(t *testing.T) {
	if _, err := Jitter(time.Duration(math.MaxInt64), bytes.NewReader(bytes.Repeat([]byte{0x7f}, 64))); err == nil {
		t.Fatal("overflowing jitter accepted")
	}
	if got, err := Jitter(time.Second, bytes.NewReader(bytes.Repeat([]byte{0}, 64))); err != nil || got < time.Second || got > 6*time.Second/5 {
		t.Fatalf("ordinary jitter got %v err %v", got, err)
	}
}
