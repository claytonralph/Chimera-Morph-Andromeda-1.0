// SPDX-License-Identifier: Apache-2.0

package diagnostics

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"time"
)

const (
	// Limits cover the maximum P01 ring while bounding untrusted input work.
	MaxBundleBytes     = 2 << 20
	MaxBundleJSONBytes = 2 << 20
)

var (
	ErrBundleSize    = errors.New("diagnostic bundle exceeds size limit")
	ErrBundleArchive = errors.New("invalid diagnostic archive")
	ErrBundleSchema  = errors.New("invalid diagnostic snapshot")
)

// ValidateAndRepackBundle accepts only the canonical P01 schema and returns a
// freshly generated ZIP. Never publish the input bytes. Repacking discards any
// unparsed container bytes and metadata. No file is extracted or opened on disk.
// This is structural validation, not authentication or proof that numeric
// measurements are truthful or safe to disclose. Caller must obtain consent.
// Caller must not mutate input concurrently and must limit reads before calling.
func ValidateAndRepackBundle(input []byte) ([]byte, error) {
	if len(input) > MaxBundleBytes {
		return nil, ErrBundleSize
	}
	z, err := zip.NewReader(bytes.NewReader(input), int64(len(input)))
	if err != nil || len(z.File) != 1 || z.Comment != "" {
		return nil, ErrBundleArchive
	}
	f := z.File[0]
	if f.Name != "diagnostics.json" || !f.Mode().IsRegular() || f.Comment != "" || len(f.Extra) != 0 || f.Flags&1 != 0 || (f.Method != zip.Store && f.Method != zip.Deflate) {
		return nil, ErrBundleArchive
	}
	if f.UncompressedSize64 > MaxBundleJSONBytes || f.CompressedSize64 > MaxBundleBytes {
		return nil, ErrBundleSize
	}
	r, err := f.Open()
	if err != nil {
		return nil, ErrBundleArchive
	}
	raw, readErr := io.ReadAll(io.LimitReader(r, MaxBundleJSONBytes+1))
	closeErr := r.Close()
	if len(raw) > MaxBundleJSONBytes {
		return nil, ErrBundleSize
	}
	if readErr != nil || closeErr != nil || uint64(len(raw)) != f.UncompressedSize64 {
		return nil, ErrBundleArchive
	}
	var s Snapshot
	if json.Unmarshal(raw, &s) != nil || !validBundleSnapshot(s) {
		return nil, ErrBundleSchema
	}
	// Comparing with the producer's exact canonical JSON rejects duplicate keys,
	// unknown fields, aliases, null optionals, arbitrary whitespace and trailing
	// data, even when encoding/json would otherwise accept them.
	canonical, err := json.Marshal(s)
	if err != nil {
		return nil, ErrBundleSchema
	}
	canonical = append(canonical, '\n')
	if !bytes.Equal(raw, canonical) {
		return nil, ErrBundleSchema
	}
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	entry, err := w.Create("diagnostics.json")
	if err == nil {
		_, err = entry.Write(canonical)
	}
	endErr := w.Close()
	if err != nil || endErr != nil {
		return nil, ErrBundleArchive
	}
	if out.Len() > MaxBundleBytes {
		return nil, ErrBundleSize
	}
	return out.Bytes(), nil
}

func validBundleSnapshot(s Snapshot) bool {
	if s.Schema != SchemaVersion || s.Events == nil || len(s.Events) > MaxCapacity || s.Evicted > s.Accepted || s.Accepted-s.Evicted != uint64(len(s.Events)) {
		return false
	}
	if s.Generation == 0 {
		return !s.Closed && s.Accepted == 0 && s.Evicted == 0 && len(s.Events) == 0
	}
	if len(s.Events) == 0 {
		return false
	}
	var last time.Time
	for i, e := range s.Events {
		if e.Sequence != s.Evicted+uint64(i)+1 || e.Generation != s.Generation || !validTime(e.At) || e.At.Location() != time.UTC || e.At.Before(last) {
			return false
		}
		last = e.At
		if e.Sequence == 1 {
			if e.Kind != Started {
				return false
			}
		} else if e.Kind == Started {
			return false
		}
		if e.Kind == Stopped && (!s.Closed || i != len(s.Events)-1) {
			return false
		}
		if i == len(s.Events)-1 && s.Closed != (e.Kind == Stopped) {
			return false
		}
		if e.Kind == Started || e.Kind == Stopped {
			if e.Component != Controller || e.Reason != "" || e.Counters != nil || e.ExchangeMillis != nil {
				return false
			}
			continue
		}
		if (e.Counters != nil) != (e.Kind == CountersObserved) || (e.ExchangeMillis != nil) != (e.Kind == ProbeSucceeded) {
			return false
		}
		o := Observation{Generation: e.Generation, At: e.At, Component: e.Component, Kind: e.Kind, Reason: e.Reason}
		if e.Counters != nil {
			o.RxBytes, o.TxBytes = e.Counters.RxBytes, e.Counters.TxBytes
		}
		if e.ExchangeMillis != nil {
			o.ExchangeMillis = *e.ExchangeMillis
		}
		if !validObservation(o) {
			return false
		}
	}
	return true
}
