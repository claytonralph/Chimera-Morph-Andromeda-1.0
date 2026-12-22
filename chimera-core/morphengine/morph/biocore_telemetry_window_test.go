// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"sync"
	"testing"
	"time"
)

func TestV83TelemetryWindowBoundaries(t *testing.T) {
	base := time.Unix(1900000000, 0)
	cases := []struct {
		label string
		in    V83TelemetryWindow
		want  string
	}{
		{"normal", V83TelemetryWindow{base, base.Add(5 * time.Millisecond), base.Add(7 * time.Millisecond)}, "bounded_local_capture"},
		{"exact_width", V83TelemetryWindow{base, base.Add(V83MaxCaptureSpan), base.Add(V83MaxCaptureSpan)}, "bounded_local_capture"},
		{"too_wide", V83TelemetryWindow{base, base.Add(V83MaxCaptureSpan + time.Nanosecond), base.Add(time.Second)}, "overlong_capture"},
		{"exact_freshness", V83TelemetryWindow{base, base, base.Add(V82MaxSampleAge)}, "bounded_local_capture"},
		{"stale", V83TelemetryWindow{base, base, base.Add(V82MaxSampleAge + time.Nanosecond)}, "invalid_or_stale"},
		{"reverse_capture", V83TelemetryWindow{base, base.Add(-time.Nanosecond), base}, "invalid_or_stale"},
		{"review_before_finish", V83TelemetryWindow{base, base.Add(time.Millisecond), base}, "invalid_or_stale"},
		{"zero_start", V83TelemetryWindow{time.Time{}, base, base}, "invalid_or_stale"},
		{"zero_finish", V83TelemetryWindow{base, time.Time{}, base}, "invalid_or_stale"},
		{"zero_review", V83TelemetryWindow{base, base, time.Time{}}, "invalid_or_stale"},
	}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			prev := tc.in
			got := AssessTelemetryWindowV83(tc.in)
			if got.Quality != tc.want {
				t.Fatalf("quality=%q want %q", got.Quality, tc.want)
			}
			if got.Evidence == "" {
				t.Fatal("empty evidence")
			}
			if tc.in != prev {
				t.Fatal("mutated input")
			}
		})
	}
}

func TestV83ConcurrentAdmissionReadOnly(t *testing.T) {
	base := time.Unix(1900000000, 0)
	w := V83TelemetryWindow{base, base, base}
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 300; j++ {
				if AssessTelemetryWindowV83(w).Quality != "bounded_local_capture" {
					t.Error("nondeterministic quality")
					return
				}
			}
		}()
	}
	wg.Wait()
}
