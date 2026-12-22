// SPDX-License-Identifier: Apache-2.0

package configstorefs

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

type failedPublicationReader struct{}

func (failedPublicationReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestVerifyPublication(t *testing.T) {
	for _, tc := range []struct {
		name   string
		actual io.Reader
		valid  bool
	}{
		{"exact", bytes.NewBufferString("fixture"), true},
		{"mismatch", bytes.NewBufferString("Fixture"), false},
		{"truncated", bytes.NewBufferString("fixtur"), false},
		{"extra", bytes.NewBufferString("fixture!"), false},
		{"empty", bytes.NewBufferString(""), false},
		{"read failure", failedPublicationReader{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := []byte("fixture")
			err := verifyPublication(tc.actual, want)
			if (err == nil) != tc.valid || string(want) != "fixture" {
				t.Fatal("unexpected publication result", err)
			}
			if tc.name == "read failure" && !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatal("read failure not preserved", err)
			}
		})
	}
}
