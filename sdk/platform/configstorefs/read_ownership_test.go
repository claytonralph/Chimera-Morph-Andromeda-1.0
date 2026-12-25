// SPDX-License-Identifier: Apache-2.0

package configstorefs

import (
	"errors"
	"io"
	"io/fs"
	"strings"
	"testing"
)

type batch39Reader struct {
	io.Reader
	closeErr error
	closed   int
}

func (r *batch39Reader) Close() error { r.closed++; return r.closeErr }

func TestBatch39ReadOwnership(t *testing.T) {
	closeFault := errors.New("synthetic close error")
	validationFault := errors.New("synthetic validation error")
	for _, c := range []struct {
		name                          string
		reader                        io.Reader
		closeErr, validationErr, want error
		value                         string
	}{
		{"success", strings.NewReader("abc"), nil, nil, nil, "abc"},
		{"close failure", strings.NewReader("abc"), closeFault, nil, closeFault, ""},
		{"oversize", strings.NewReader("abcd"), nil, nil, ErrLimit, ""},
		{"read and close failure", failedPublicationReader{}, closeFault, nil, io.ErrUnexpectedEOF, ""},
		{"validation and close failure", strings.NewReader("abc"), closeFault, validationFault, validationFault, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := &batch39Reader{Reader: c.reader, closeErr: c.closeErr}
			got, err := readOwnedRecord(r, 3, func() error { return c.validationErr })
			if !errors.Is(err, c.want) || (c.closeErr != nil && !errors.Is(err, c.closeErr)) || r.closed != 1 || string(got) != c.value || (err != nil && got != nil) {
				t.Fatalf("unexpected result: data=%d error=%v closes=%d", len(got), err, r.closed)
			}
		})
	}
}

func TestBatch40AcquiredHandleNotAbsence(t *testing.T) {
	for _, tc := range []struct {
		name              string
		reader            io.Reader
		validation, close error
	}{
		{"read", batch40AbsentReader{}, nil, nil},
		{"validation", strings.NewReader("abc"), fs.ErrNotExist, nil},
		{"close", strings.NewReader("abc"), nil, fs.ErrNotExist},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &batch39Reader{Reader: tc.reader, closeErr: tc.close}
			data, err := readOwnedRecord(r, 3, func() error { return tc.validation })
			if data != nil || !errors.Is(err, ErrUnsafe) || errors.Is(err, fs.ErrNotExist) || r.closed != 1 {
				t.Fatalf("data=%d err=%v closes=%d", len(data), err, r.closed)
			}
		})
	}
}

type batch40AbsentReader struct{}

func (batch40AbsentReader) Read([]byte) (int, error) { return 0, fs.ErrNotExist }
