// SPDX-License-Identifier: Apache-2.0

package enduranceanalysis

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func row(ms int64, probe string, lat int) string {
	return fmt.Sprintf(`{"elapsed_ms":%d,"probe":%q,"probe_ms":%d,"active":true,"recent_handshake":true,"heap_bytes":100,"goroutines":4,"rx_bytes":2,"tx_bytes":3}`, ms, probe, lat) + "\n"
}
func policy() Policy { return Policy{MinSamples: 2, MaxGapMS: 100, MaxLatencyP95MS: 20} }
func TestGood(t *testing.T) {
	r, e := Analyse(strings.NewReader(row(0, "ok", 10)+row(100, "ok", 20)), policy())
	if e != nil || !r.SampleCriteriaMet || r.LatencyP50MS != 10 || r.LatencyP95MS != 20 {
		t.Fatalf("%+v %v", r, e)
	}
}
func TestFailure(t *testing.T) {
	r, e := Analyse(strings.NewReader(row(0, "dial_failed", 0)+row(10, "ok", 5)+row(20, "read_failed", 0)), policy())
	if e != nil || r.SampleCriteriaMet || r.Outages != 2 || r.Recoveries != 1 || r.AuthenticatedFailures != 2 || !r.UnresolvedOutage || r.LongestObservedRecoveryMS != 10 {
		t.Fatalf("%+v %v", r, e)
	}
}
func TestGap(t *testing.T) {
	r, e := Analyse(strings.NewReader(row(0, "read_failed", 0)+row(101, "ok", 5)+row(102, "read_failed", 0)+row(103, "skipped", 0)+row(104, "ok", 5)), policy())
	if e != nil || r.Gaps != 1 || r.InterruptedStreaks != 2 || r.Recoveries != 0 || r.SampleCriteriaMet {
		t.Fatalf("%+v %v", r, e)
	}
}
func TestReject(t *testing.T) {
	for name, data := range map[string]string{"empty": "", "duplicate": strings.Replace(row(0, "ok", 0), `"probe":"ok"`, `"probe":"ok","probe":"skipped"`, 1), "missing": `{"probe":"ok"}`, "trailing": strings.TrimSpace(row(0, "ok", 1)) + `{}`, "unknown": row(0, "unknown", 1), "negative": row(-1, "ok", 1), "reordered": row(1, "ok", 1) + row(0, "ok", 1), "oversize": strings.Repeat("x", MaxLine+1), "null": strings.Replace(row(0, "ok", 1), `"active":true`, `"active":null`, 1)} {
		t.Run(name, func(t *testing.T) {
			if _, e := Analyse(strings.NewReader(data), policy()); e == nil {
				t.Fatal("accepted invalid data")
			}
		})
	}
}
func TestNoSuccess(t *testing.T) {
	p := policy()
	p.MaxSkipped = 3
	r, e := Analyse(strings.NewReader(row(0, "skipped", 0)+row(1, "skipped", 0)), p)
	if e != nil || r.SampleCriteriaMet {
		t.Fatal(r, e)
	}
}
func TestField(t *testing.T) {
	f, e := os.Open("testdata/field-stall.jsonl")
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	p := policy()
	p.MaxGapMS = 10000
	r, e := Analyse(f, p)
	if e != nil || r.Samples != 43 || r.Success != 1 || r.Failed != 42 || r.Outages != 2 || r.Recoveries != 1 || r.LatencyP95MS != 160 || r.SampleCriteriaMet {
		t.Fatal(r, e)
	}
}
func TestStress(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 10000; i++ {
		b.WriteString(row(int64(i), "ok", 10))
	}
	r, e := Analyse(strings.NewReader(b.String()), policy())
	if e != nil || r.Samples != 10000 || !r.SampleCriteriaMet {
		t.Fatal(r, e)
	}
}
