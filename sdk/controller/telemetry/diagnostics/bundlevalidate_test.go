// SPDX-License-Identifier: Apache-2.0

package diagnostics

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

func p08Journal(t testing.TB, capacity int) *Journal {
	t.Helper()
	j, err := New(capacity)
	if err != nil {
		t.Fatal(err)
	}
	return j
}
func p08Bundle(t testing.TB, j *Journal) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := j.WriteBundle(&b); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}
func p08Zip(t testing.TB, name string, raw []byte, change func(*zip.FileHeader), extra bool) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	h := &zip.FileHeader{Name: name, Method: zip.Deflate}
	if change != nil {
		change(h)
	}
	f, err := w.CreateHeader(h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Write(raw); err != nil && !strings.HasSuffix(name, "/") {
		t.Fatal(err)
	}
	if extra {
		if _, err = w.Create("private.key"); err != nil {
			t.Fatal(err)
		}
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}
func p08JSON(t testing.TB, b []byte) []byte {
	t.Helper()
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	r, err := z.File[0].Open()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	v, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return v
}
func p08Reject(t testing.TB, b []byte, want error) {
	t.Helper()
	out, err := ValidateAndRepackBundle(b)
	if !errors.Is(err, want) || out != nil {
		t.Fatalf("out=%d error=%v want=%v", len(out), err, want)
	}
}
func TestP08ActualJournalRoundTrip(t *testing.T) {
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, cap := range []int{1, 2, MaxCapacity} {
		j := p08Journal(t, cap)
		for stage := 0; stage < 4; stage++ {
			switch stage {
			case 1:
				if err := j.Begin(3, at); err != nil {
					t.Fatal(err)
				}
			case 2:
				for i := 0; i < MaxCapacity+4; i++ {
					o := Observation{Generation: 3, At: at.Add(time.Duration(i) * time.Second), Component: Probe, Kind: ProbeSucceeded, ExchangeMillis: uint32(i)}
					if err := j.Record(o); err != nil {
						t.Fatal(err)
					}
				}
			case 3:
				if err := j.End(3, at.Add(2*time.Hour)); err != nil {
					t.Fatal(err)
				}
			}
			b := p08Bundle(t, j)
			out, err := ValidateAndRepackBundle(b)
			if err != nil {
				t.Fatalf("cap=%d stage=%d: %v", cap, stage, err)
			}
			if !bytes.Equal(p08JSON(t, b), p08JSON(t, out)) {
				t.Fatal("snapshot changed")
			}
			again, err := ValidateAndRepackBundle(out)
			if err != nil || !bytes.Equal(again, out) {
				t.Fatal("not idempotent", err)
			}
		}
	}
}
func TestP08SchemaRejection(t *testing.T) {
	j := p08Journal(t, 8)
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := j.Begin(1, at); err != nil {
		t.Fatal(err)
	}
	if err := j.Record(Observation{Generation: 1, At: at, Component: Probe, Kind: ProbeSucceeded, ExchangeMillis: 0}); err != nil {
		t.Fatal(err)
	}
	raw := string(p08JSON(t, p08Bundle(t, j)))
	cases := map[string]string{
		"secret field":     strings.Replace(raw, `"schema":1`, `"schema":1,"private_key":"SECRET"`, 1),
		"duplicate":        strings.Replace(raw, `"schema":1`, `"schema":1,"schema":1`, 1),
		"case alias":       strings.Replace(raw, `"schema"`, `"Schema"`, 1),
		"trailing":         raw + `{"token":"SECRET"}`,
		"whitespace":       " " + raw,
		"component":        strings.Replace(raw, `"probe"`, `"SECRET"`, 1),
		"reason":           strings.Replace(raw, `"exchange_ms":0`, `"reason":"SECRET","exchange_ms":0`, 1),
		"null optional":    strings.Replace(raw, `"exchange_ms":0`, `"exchange_ms":0,"reason":null`, 1),
		"missing latency":  strings.Replace(raw, `,"exchange_ms":0`, ``, 1),
		"wrong version":    strings.Replace(raw, `"schema":1`, `"schema":2`, 1),
		"wrong generation": strings.Replace(raw, `"generation":1`, `"generation":2`, 1),
		"wrong sequence":   strings.Replace(raw, `"sequence":2`, `"sequence":3`, 1),
		"wrong accepted":   strings.Replace(raw, `"accepted":2`, `"accepted":3`, 1),
		"wrong closed":     strings.Replace(raw, `"closed":false`, `"closed":true`, 1),
		"offset":           strings.Replace(raw, `00:00:00Z`, `00:00:00+00:00`, 1),
	}
	for name, v := range cases {
		t.Run(name, func(t *testing.T) {
			p08Reject(t, p08Zip(t, "diagnostics.json", []byte(v), nil, false), ErrBundleSchema)
		})
	}
}
func TestP08ArchiveRejection(t *testing.T) {
	raw := p08JSON(t, p08Bundle(t, p08Journal(t, 1)))
	for _, name := range []string{"../diagnostics.json", "/diagnostics.json", "diagnostics.json/", "private.key", "DIAGNOSTICS.JSON", "sub/diagnostics.json"} {
		p08Reject(t, p08Zip(t, name, raw, nil, false), ErrBundleArchive)
	}
	p08Reject(t, p08Zip(t, "diagnostics.json", raw, nil, true), ErrBundleArchive)
	p08Reject(t, p08Zip(t, "diagnostics.json", raw, func(h *zip.FileHeader) { h.SetMode(os.ModeSymlink | 0777) }, false), ErrBundleArchive)
	p08Reject(t, p08Zip(t, "diagnostics.json", raw, func(h *zip.FileHeader) { h.Comment = "SECRET" }, false), ErrBundleArchive)
	p08Reject(t, p08Zip(t, "diagnostics.json", raw, func(h *zip.FileHeader) { h.Extra = []byte{0xfe, 0xca, 1, 0, 42} }, false), ErrBundleArchive)
	p08Reject(t, []byte("not zip"), ErrBundleArchive)
	p08Reject(t, make([]byte, MaxBundleBytes+1), ErrBundleSize)
	p08Reject(t, p08Zip(t, "diagnostics.json", bytes.Repeat([]byte("x"), MaxBundleJSONBytes+1), nil, false), ErrBundleSize)
}
func TestP08SnapshotInvariants(t *testing.T) {
	j := p08Journal(t, 3)
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := j.Begin(1, at); err != nil {
		t.Fatal(err)
	}
	if err := j.Record(Observation{Generation: 1, At: at, Component: Backend, Kind: CountersObserved, RxBytes: 12}); err != nil {
		t.Fatal(err)
	}
	if err := j.End(1, at); err != nil {
		t.Fatal(err)
	}
	changes := []func(*Snapshot){func(s *Snapshot) { s.Events[1].Counters = nil }, func(s *Snapshot) { s.Events[1].Kind = Started }, func(s *Snapshot) { s.Events[1].Kind = Stopped }, func(s *Snapshot) { s.Events[2].At = at.Add(-time.Second) }, func(s *Snapshot) { s.Events[0].Component = Backend }, func(s *Snapshot) { s.Events[1].Reason = Timeout }, func(s *Snapshot) { s.Evicted = ^uint64(0) }, func(s *Snapshot) { s.Events[0].At = time.Time{} }, func(s *Snapshot) { s.Events[1].Generation = 2 }, func(s *Snapshot) { s.Events[0].Kind = HandshakeObserved }}
	for i, change := range changes {
		s := j.Snapshot()
		change(&s)
		v, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		v = append(v, '\n')
		out, err := ValidateAndRepackBundle(p08Zip(t, "diagnostics.json", v, nil, false))
		if !errors.Is(err, ErrBundleSchema) || out != nil {
			t.Fatalf("case %d: %v", i, err)
		}
	}
}
func TestP08DiscardUnparsedBytes(t *testing.T) {
	b := p08Bundle(t, p08Journal(t, 1))
	b = append(b, []byte("SECRET TRAILER")...)
	out, err := ValidateAndRepackBundle(b)
	if err != nil {
		if !errors.Is(err, ErrBundleArchive) {
			t.Fatal(err)
		}
		return
	}
	if bytes.Contains(out, []byte("SECRET TRAILER")) {
		t.Fatal("trailer retained")
	}
}
func TestP08CorruptPayload(t *testing.T) {
	raw := p08JSON(t, p08Bundle(t, p08Journal(t, 1)))
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	f, err := w.CreateHeader(&zip.FileHeader{Name: "diagnostics.json", Method: zip.Store})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	v := b.Bytes()
	i := bytes.Index(v, raw)
	if i < 0 {
		t.Fatal("fixture")
	}
	v[i+1] ^= 1
	p08Reject(t, v, ErrBundleArchive)
}
func FuzzP08Validate(f *testing.F) {
	f.Add(p08Bundle(f, p08Journal(f, 1)))
	f.Add([]byte("not zip"))
	f.Fuzz(func(t *testing.T, b []byte) {
		out, err := ValidateAndRepackBundle(b)
		if err != nil {
			if out != nil {
				t.Fatal("partial output")
			}
			return
		}
		again, err := ValidateAndRepackBundle(out)
		if err != nil || !bytes.Equal(out, again) {
			t.Fatal("noncanonical output", err)
		}
	})
}
