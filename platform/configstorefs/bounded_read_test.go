// SPDX-License-Identifier: Apache-2.0

package configstorefs

import (
	"errors"
	"io"
	"strings"
	"testing"
)

type batch48DelayedReader struct {
	empty int
	next  io.Reader
}

func (r *batch48DelayedReader) Read(p []byte) (int, error) {
	if r.empty > 0 {
		r.empty--
		return 0, nil
	}
	return r.next.Read(p)
}

func TestBatch48StorageRejectsStalledReads(t *testing.T) {
	closeFault := errors.New("synthetic close error")
	for _, c := range []struct {
		name    string
		empties int
		want    error
	}{{"transient", 3, nil}, {"stalled", 101, io.ErrNoProgress}} {
		t.Run(c.name, func(t *testing.T) {
			r := &batch39Reader{Reader: &batch48DelayedReader{c.empties, strings.NewReader("fixture")}}
			data, err := readOwnedRecord(r, 7, func() error { return nil })
			if !errors.Is(err, c.want) || r.closed != 1 || (c.want != nil && data != nil) || (c.want == nil && string(data) != "fixture") {
				t.Fatalf("unexpected result: bytes=%d err=%v closes=%d", len(data), err, r.closed)
			}
			err = verifyPublication(&batch48DelayedReader{c.empties, strings.NewReader("fixture")}, []byte("fixture"))
			if !errors.Is(err, c.want) {
				t.Fatalf("readback: %v", err)
			}
		})
	}
	r := &batch39Reader{Reader: &batch48DelayedReader{101, strings.NewReader("fixture")}, closeErr: closeFault}
	data, err := readOwnedRecord(r, 7, func() error { return nil })
	if data != nil || !errors.Is(err, io.ErrNoProgress) || !errors.Is(err, closeFault) || r.closed != 1 {
		t.Fatalf("combined error: %v", err)
	}
}

type batch48InvalidCount struct{}

func (batch48InvalidCount) Read(p []byte) (int, error) { return -1, nil }
func TestBatch48StorageRejectsInvalidReadCount(t *testing.T) {
	r := &batch39Reader{Reader: batch48InvalidCount{}}
	data, err := readOwnedRecord(r, 7, func() error { return nil })
	if data != nil || err == nil || r.closed != 1 {
		t.Fatalf("invalid reader accepted: %v", err)
	}
	if err = verifyPublication(batch48InvalidCount{}, []byte("fixture")); err == nil {
		t.Fatal("invalid readback accepted")
	}
}
