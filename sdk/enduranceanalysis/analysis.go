// SPDX-License-Identifier: Apache-2.0

// Package enduranceanalysis analyses sampled observations, not continuous uptime.
package enduranceanalysis

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
)

const MaxSamples = 1_000_000
const MaxLine = 64 * 1024

type Policy struct {
	MinSamples                           int
	MinSpanMS, MaxGapMS, MaxLatencyP95MS int64
	MaxFailures, MaxSkipped              int
}
type Report struct {
	Samples, Success, Failed, Skipped, AuthenticatedFailures int
	Outages, Recoveries, InterruptedStreaks                  int
	UnresolvedOutage                                         bool
	SpanMS, LargestGapMS, LongestObservedRecoveryMS          int64
	Gaps                                                     int
	LatencyMinMS, LatencyP50MS, LatencyP95MS, LatencyMaxMS   int64
	HeapFirst, HeapLast, HeapPeak                            uint64
	GoroutinesFirst, GoroutinesLast, GoroutinesPeak          int64
	CounterResets                                            int
	SampleCriteriaMet                                        bool
	Reasons                                                  []string
	Scope                                                    string
}
type sample struct {
	Elapsed    *int64  `json:"elapsed_ms"`
	Probe      *string `json:"probe"`
	Latency    *int64  `json:"probe_ms"`
	Active     *bool   `json:"active"`
	Auth       *bool   `json:"recent_handshake"`
	Heap       *uint64 `json:"heap_bytes"`
	Goroutines *int64  `json:"goroutines"`
	Rx         *uint64 `json:"rx_bytes"`
	Tx         *uint64 `json:"tx_bytes"`
}

// Only the documented projection contributes to calculations. Other recorder
// fields are ignored; no raw lines, network identifiers or strings are exported.
func parse(line []byte) (sample, error) {
	var s sample
	d := json.NewDecoder(bytes.NewReader(line))
	t, e := d.Token()
	if e != nil || t != json.Delim('{') {
		return s, errors.New("expected object")
	}
	seen := map[string]bool{}
	for d.More() {
		k, e := d.Token()
		if e != nil {
			return s, e
		}
		key, ok := k.(string)
		if !ok || seen[key] {
			return s, errors.New("duplicate field")
		}
		for _, field := range []string{"elapsed_ms", "probe", "probe_ms", "active", "recent_handshake", "heap_bytes", "goroutines", "rx_bytes", "tx_bytes"} {
			if key != field && strings.EqualFold(key, field) {
				return s, errors.New("ambiguous field")
			}
		}
		seen[key] = true
		var raw json.RawMessage
		if e = d.Decode(&raw); e != nil {
			return s, e
		}
	}
	if _, e = d.Token(); e != nil {
		return s, e
	}
	if _, e = d.Token(); e != io.EOF {
		return s, errors.New("trailing data")
	}
	if e = json.Unmarshal(line, &s); e != nil {
		return s, e
	}
	if s.Elapsed == nil || s.Probe == nil || s.Latency == nil || s.Active == nil || s.Auth == nil || s.Heap == nil || s.Goroutines == nil || s.Rx == nil || s.Tx == nil {
		return s, errors.New("missing sample field")
	}
	if *s.Elapsed < 0 || *s.Latency < 0 || *s.Goroutines < 0 {
		return s, errors.New("negative measurement")
	}
	if *s.Probe == "ok" && !*s.Active {
		return s, errors.New("success on inactive session")
	}
	switch *s.Probe {
	case "ok", "skipped", "dial_failed", "write_failed", "read_failed", "invalid_reply", "random_error":
	default:
		return s, errors.New("unknown probe outcome")
	}
	return s, nil
}

// Analyse requires a complete ordered stream from one session. A gap or skipped
// observation breaks continuity; no recovery duration is inferred across it.
func Analyse(r io.Reader, p Policy) (Report, error) {
	var out Report
	if r == nil || p.MinSamples < 1 || p.MinSamples > MaxSamples || p.MinSpanMS < 0 || p.MaxGapMS <= 0 || p.MaxLatencyP95MS < 0 || p.MaxFailures < 0 || p.MaxSkipped < 0 {
		return out, errors.New("invalid analysis policy")
	}
	out.Scope = "Sampled nonce exchanges only; not continuous uptime, leak, native or release qualification."
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4096), MaxLine)
	var first, last, streak int64
	var prevRx, prevTx uint64
	inStreak := false
	lat := make([]int64, 0)
	for sc.Scan() {
		if out.Samples == MaxSamples {
			return Report{}, errors.New("sample limit exceeded")
		}
		s, e := parse(sc.Bytes())
		if e != nil {
			return Report{}, fmt.Errorf("invalid sample %d", out.Samples+1)
		}
		now := *s.Elapsed
		if out.Samples == 0 {
			first = now
			out.HeapFirst = *s.Heap
			out.GoroutinesFirst = *s.Goroutines
		} else {
			if now <= last {
				return Report{}, fmt.Errorf("non-increasing elapsed time at sample %d", out.Samples+1)
			}
			gap := now - last
			if gap > out.LargestGapMS {
				out.LargestGapMS = gap
			}
			if gap > p.MaxGapMS {
				out.Gaps++
				if inStreak {
					out.InterruptedStreaks++
					inStreak = false
				}
			}
			if *s.Rx < prevRx || *s.Tx < prevTx {
				out.CounterResets++
			}
		}
		out.Samples++
		last = now
		prevRx = *s.Rx
		prevTx = *s.Tx
		out.HeapLast = *s.Heap
		out.GoroutinesLast = *s.Goroutines
		if *s.Heap > out.HeapPeak {
			out.HeapPeak = *s.Heap
		}
		if *s.Goroutines > out.GoroutinesPeak {
			out.GoroutinesPeak = *s.Goroutines
		}
		switch *s.Probe {
		case "skipped":
			out.Skipped++
			if inStreak {
				out.InterruptedStreaks++
				inStreak = false
			}
		case "ok":
			out.Success++
			lat = append(lat, *s.Latency)
			if inStreak {
				out.Recoveries++
				d := now - streak
				if d > out.LongestObservedRecoveryMS {
					out.LongestObservedRecoveryMS = d
				}
				inStreak = false
			}
		default:
			out.Failed++
			if *s.Auth {
				out.AuthenticatedFailures++
			}
			if !inStreak {
				out.Outages++
				streak = now
				inStreak = true
			}
		}
	}
	if sc.Err() != nil {
		return Report{}, errors.New("unreadable or oversized sample")
	}
	if out.Samples == 0 {
		return Report{}, errors.New("empty recording")
	}
	out.SpanMS = last - first
	out.UnresolvedOutage = inStreak
	if len(lat) > 0 {
		sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
		n := len(lat)
		out.LatencyMinMS = lat[0]
		out.LatencyMaxMS = lat[n-1]
		out.LatencyP50MS = lat[(n*50+99)/100-1]
		out.LatencyP95MS = lat[(n*95+99)/100-1]
	}
	if out.Samples < p.MinSamples {
		out.Reasons = append(out.Reasons, "insufficient_samples")
	}
	if out.SpanMS < p.MinSpanMS {
		out.Reasons = append(out.Reasons, "insufficient_span")
	}
	if out.Gaps > 0 {
		out.Reasons = append(out.Reasons, "sample_gaps")
	}
	if out.Failed > p.MaxFailures {
		out.Reasons = append(out.Reasons, "probe_failures")
	}
	if out.Skipped > p.MaxSkipped {
		out.Reasons = append(out.Reasons, "skipped_probes")
	}
	if out.Success == 0 {
		out.Reasons = append(out.Reasons, "no_success_evidence")
	}
	if out.LatencyP95MS > p.MaxLatencyP95MS {
		out.Reasons = append(out.Reasons, "latency_threshold")
	}
	if inStreak || out.InterruptedStreaks > 0 {
		out.Reasons = append(out.Reasons, "incomplete_outage_evidence")
	}
	out.SampleCriteriaMet = len(out.Reasons) == 0
	return out, nil
}
