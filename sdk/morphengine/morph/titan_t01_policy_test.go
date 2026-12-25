// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"math"
	"sync"
	"testing"
	"time"
)

// Invalid configured profiles must not acquire optional padding authority
// merely because the living-policy adaptation is enabled.
func TestTitanT01InvalidProfileAdmission(t *testing.T) {
	for _, profile := range []uint32{4, 99, math.MaxUint32} {
		for _, living := range []bool{false, true} {
			var r PeerRuntime
			var c DeviceConfig
			c.Enabled.Store(true)
			c.Adaptive.Store(true)
			c.V61Scheduler.Store(true)
			c.V70LivingPolicy.Store(living)
			c.V64ShapingProfile.Store(profile)
			c.MaxPadding.Store(96)
			req := PaddingRequest{PacketSize: 200, InnerSize: 180, TunnelMTU: 1420, MinMessageSize: 16, MaxMessageSize: 65535}
			for _, sample := range []uint32{2, 17, 24, 42, 255, math.MaxUint32} {
				extra, _ := r.SelectPadding(&c, req, func() uint32 { return sample })
				if extra != 0 {
					t.Errorf("invalid profile %d living=%v sample=%d admitted %d bytes", profile, living, sample, extra)
				}
			}
		}
	}
}

// Same timestamp and random sample must produce one shared transition,
// regardless of which caller acquires the controller lock first.
func TestTitanT01ConcurrentEpochBoundary(t *testing.T) {
	var c Controller
	start := time.Unix(1000, 0)
	first := c.Next(start, 2)
	for i := 1; i <= 128; i++ {
		now := start.Add(time.Duration(i) * MaxEpoch)
		const workers = 16
		var wg sync.WaitGroup
		release := make(chan struct{})
		results := make(chan Profile, workers)
		for j := 0; j < workers; j++ {
			wg.Add(1)
			go func() { defer wg.Done(); <-release; results <- c.Next(now, 2) }()
		}
		close(release)
		wg.Wait()
		close(results)
		p, epoch, ready := c.Snapshot()
		if !ready || epoch != uint64(i) || p == first {
			t.Fatalf("epoch %d: profile=%d epoch=%d ready=%v", i, p, epoch, ready)
		}
		for got := range results {
			if got != p {
				t.Fatalf("epoch %d inconsistent result %d vs %d", i, got, p)
			}
		}
		first = p
	}
}

// Full signed input domain for MTU limits, including extreme integers.
func FuzzTitanT01MTUEnvelope(f *testing.F) {
	for _, s := range [][5]int{{1420, 1500, 32, 65535, 1280}, {1420, 0, 32, 65535, 0}, {math.MaxInt, 0, 32, math.MaxInt, 0}, {math.MinInt, 1500, 32, 65535, 1280}, {1420, 575, 32, 65535, 9001}, {1420, 576, 529, 65535, 576}, {1420, 9000, 32, 65535, 9000}} {
		f.Add(s[0], s[1], s[2], s[3], s[4])
	}
	f.Fuzz(func(t *testing.T, tunnel, path, overhead, max, approved int) {
		got := WirePayloadLimit(tunnel, path, overhead, max)
		if got < 0 || (got > 0 && (got > max || got < overhead)) {
			t.Fatalf("wire=%d max=%d overhead=%d", got, max, overhead)
		}
		if tunnel <= 0 || overhead <= 0 || max <= 0 || overhead > max || (path != 0 && (path < MinConfiguredPathMTU || path > MaxConfiguredPathMTU)) {
			if got != 0 {
				t.Fatal("invalid inputs admitted")
			}
		}
		if path >= MinConfiguredPathMTU && path <= MaxConfiguredPathMTU && got > path-OuterIPv6UDPOverhead {
			t.Fatal("path ceiling exceeded")
		}
		limited := ApplyApprovedOuterMTU(got, approved)
		if limited < 0 || limited > got {
			t.Fatal("approved ceiling expanded limit")
		}
		if approved != 0 && (approved < MinConfiguredPathMTU || approved > MaxConfiguredPathMTU) && limited != 0 {
			t.Fatal("invalid approved ceiling admitted")
		}
		if approved >= MinConfiguredPathMTU && approved <= MaxConfiguredPathMTU && limited > approved-OuterIPv6UDPOverhead {
			t.Fatal("approved ceiling exceeded")
		}
	})
}

func BenchmarkTitanT01PolicyAdmission(b *testing.B) {
	for _, living := range []bool{false, true} {
		name := "static"
		if living {
			name = "living"
		}
		b.Run(name, func(b *testing.B) {
			var r PeerRuntime
			var c DeviceConfig
			c.Enabled.Store(true)
			c.Adaptive.Store(true)
			c.V61Scheduler.Store(true)
			c.V70LivingPolicy.Store(living)
			c.V64ShapingProfile.Store(uint32(ShapingDiversity))
			c.MaxPadding.Store(96)
			c.OuterPathMTU.Store(1500)
			c.PathApprovedOuterMTU.Store(1280)
			req := PaddingRequest{PacketSize: 200, InnerSize: 180, TunnelMTU: 1420, MinMessageSize: 16, MaxMessageSize: 65535}
			var n uint32
			sample := func() uint32 { n += 31; return n }
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				r.SelectPadding(&c, req, sample)
			}
		})
	}
}
