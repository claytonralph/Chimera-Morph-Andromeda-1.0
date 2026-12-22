// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package main

import (
	"io"
	"strings"
	"testing"
)

type batch47ReaderFunc func([]byte) (int, error)

func (f batch47ReaderFunc) Read(p []byte) (int, error) { return f(p) }

func TestBatch47BoundedLocalInputReaderContract(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input io.Reader
	}{
		{"negative count", batch47ReaderFunc(func([]byte) (int, error) { return -1, nil })},
		{"excess count", batch47ReaderFunc(func(p []byte) (int, error) { return len(p) + 1, io.EOF })},
		{"partial error", batch47ReaderFunc(func(p []byte) (int, error) { return copy(p, "secret"), io.ErrUnexpectedEOF })},
		{"oversize", strings.NewReader("123456789")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := readBoundedLocalInput(tc.input, 8)
			if err == nil || raw != nil {
				t.Fatal("invalid read returned data or success")
			}
		})
	}
	raw, err := readBoundedLocalInput(batch47ReaderFunc(func(p []byte) (int, error) { return copy(p, "complete"), io.EOF }), 8)
	if err != nil || string(raw) != "complete" {
		t.Fatal("data with EOF rejected", err)
	}
}
