// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestLogStoreRetention(t *testing.T) {
	for _, capacity := range []int{100, 500, 850, 2000} {
		t.Run(fmt.Sprint(capacity), func(t *testing.T) {
			s := NewLogStore(capacity)
			if s.Snapshot() != nil {
				t.Fatal("empty snapshot changed")
			}
			for i := 0; i < 3*capacity+7; i++ {
				s.Add("INFO", fmt.Sprintf("entry-%d", i))
				if i == 0 || i == capacity-1 || i == capacity || i == 3*capacity+6 {
					got := s.Snapshot()
					wantLen := min(i+1, capacity)
					if len(got) != wantLen {
						t.Fatalf("length %d, want %d", len(got), wantLen)
					}
					for j, line := range got {
						if !strings.HasSuffix(line, fmt.Sprintf(" [INFO] entry-%d", i+1-wantLen+j)) {
							t.Fatalf("entry %d out of order: %q", j, line)
						}
					}
				}
			}
			if len(s.entries) != capacity {
				t.Fatal("retention exceeded")
			}
		})
	}
}

func TestLogStoreSnapshotOwnership(t *testing.T) {
	s := NewLogStore(100)
	for i := 0; i < 105; i++ {
		s.Add("INFO", fmt.Sprint(i))
	}
	first := s.Snapshot()
	original := first[0]
	first[0] = "caller mutation"
	if s.Snapshot()[0] != original {
		t.Fatal("caller changed store")
	}
	second := s.Snapshot()
	s.Add("INFO", "new")
	if second[0] != original || !strings.HasSuffix(second[99], " [INFO] 104") {
		t.Fatal("later append changed prior snapshot")
	}
}

func TestLogStoreConcurrentWritersAndReaders(t *testing.T) {
	s := NewLogStore(500)
	var wg sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 1000; i++ {
				s.Add("INFO", fmt.Sprintf("%d/%d", worker, i))
				if i%17 == 0 && len(s.Snapshot()) > 500 {
					t.Error("snapshot exceeded retention")
				}
			}
		}(worker)
	}
	wg.Wait()
	got := s.Snapshot()
	if len(got) != 500 {
		t.Fatalf("retained %d entries", len(got))
	}
	seen := make(map[string]bool)
	for _, line := range got {
		if seen[line] {
			t.Fatalf("duplicate entry %q", line)
		}
		seen[line] = true
	}
}

func TestLogStoreDefaultAndZeroValue(t *testing.T) {
	if NewLogStore(99).max != 500 {
		t.Fatal("default changed")
	}
	var zero LogStore
	zero.Add("INFO", "discarded")
	if zero.Snapshot() != nil {
		t.Fatal("zero-value behaviour changed")
	}
}

func BenchmarkLogStoreFull(b *testing.B) {
	s := NewLogStore(2000)
	for i := 0; i < 2000; i++ {
		s.Add("INFO", "fixture")
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.Add("INFO", "fixture")
	}
}

func TestLogOutputEmptyAndPopulated(t *testing.T) {
	a := &appServer{logs: NewLogStore(500)}
	for _, populated := range []bool{false, true} {
		if populated {
			a.logs.Add("INFO", "fixture")
		}
		w := httptest.NewRecorder()
		a.logOutput(w, httptest.NewRequest(http.MethodGet, "/api/logs", nil))
		var result struct {
			Lines []string `json:"lines"`
		}
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Lines == nil {
			t.Fatal("log endpoint must return a JSON array")
		}
		if populated && (len(result.Lines) != 1 || !strings.HasSuffix(result.Lines[0], " [INFO] fixture")) {
			t.Fatal("populated log output lost")
		}
		if !populated && len(result.Lines) != 0 {
			t.Fatal("empty log output not empty")
		}
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("log response must not be cached")
		}
	}
}
