// SPDX-License-Identifier: Apache-2.0

package main

import (
	"io"
	"reflect"
	"testing"

	"chimera.dev/contracts"
)

// fixtureManager records lifecycle calls for app tests.
type fixtureManager struct {
	calls      *[]string
	connectErr error
}

func (m fixtureManager) Connect(string, string) error {
	*m.calls = append(*m.calls, "connect")
	return m.connectErr
}
func (m fixtureManager) Disconnect() error        { *m.calls = append(*m.calls, "disconnect"); return nil }
func (m fixtureManager) Status() contracts.Status { return contracts.Status{} }

func requireCalls(t *testing.T, got *[]string, want ...string) {
	t.Helper()
	if !reflect.DeepEqual(*got, want) {
		t.Fatalf("got %v want %v", *got, want)
	}
}

// stalledReader returns zero bytes a few times before its text, the way a
// slow pipe can.
type stalledReader struct {
	remaining int
	text      string
}

func (r *stalledReader) Read(p []byte) (int, error) {
	if r.remaining > 0 {
		r.remaining--
		return 0, nil
	}
	if r.text == "" {
		return 0, io.EOF
	}
	n := copy(p, r.text)
	r.text = r.text[n:]
	return n, nil
}
