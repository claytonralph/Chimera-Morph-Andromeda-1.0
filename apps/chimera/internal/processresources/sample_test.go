// SPDX-License-Identifier: Apache-2.0

package processresources

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"chimera.dev/resourcemonitor"
)

func TestSampleComposition(t *testing.T) {
	base := resourcemonitor.Sample{Epoch: 7, Elapsed: time.Second}
	base.Gauges[resourcemonitor.HeapBytes] = resourcemonitor.Gauge{Value: 1024, Present: true}
	base.Gauges[resourcemonitor.Goroutines] = resourcemonitor.Gauge{Value: 2, Present: true}
	for _, tc := range []struct {
		name  string
		probe func() (uint64, error)
		want  resourcemonitor.Gauge
		json  string
	}{
		{"absent", nil, resourcemonitor.Gauge{}, `{}`},
		{"failure", func() (uint64, error) { return 42, errors.New("private error") }, resourcemonitor.Gauge{}, `{}`},
		{"zero", func() (uint64, error) { return 0, nil }, resourcemonitor.Gauge{Present: true}, `{"process_open_handles":0}`},
		{"present", func() (uint64, error) { return 42, nil }, resourcemonitor.Gauge{Value: 42, Present: true}, `{"process_open_handles":42}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := withHandles(base, tc.probe)
			want := base
			want.Gauges[resourcemonitor.OpenHandles] = tc.want
			if s != want {
				t.Fatalf("sample mismatch: %+v", s)
			}
			out := struct {
				Handles *uint64 `json:"process_open_handles,omitempty"`
			}{HandleCount(s)}
			raw, err := json.Marshal(out)
			if err != nil || string(raw) != tc.json {
				t.Fatalf("projection mismatch: %s %v", raw, err)
			}
			if out.Handles != nil {
				*out.Handles = 99
				if s != want {
					t.Fatal("projection aliases sample")
				}
			}
		})
	}
}

func TestReadLocalProcess(t *testing.T) {
	s := Read(3, time.Second)
	if s.Epoch != 3 || s.Elapsed != time.Second || !s.Gauges[resourcemonitor.HeapBytes].Present || !s.Gauges[resourcemonitor.Goroutines].Present {
		t.Fatal(s)
	}
	if h := s.Gauges[resourcemonitor.OpenHandles]; !h.Present && h.Value != 0 {
		t.Fatal(h)
	}
}
