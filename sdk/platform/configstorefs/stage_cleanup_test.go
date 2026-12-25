// SPDX-License-Identifier: Apache-2.0

package configstorefs

import (
	"errors"
	"io/fs"
	"testing"
)

func TestBatch43CloseOncePreservesFailure(t *testing.T) {
	fault := errors.New("synthetic closure fault")
	calls := 0
	closeOwner := closeOnce(func() error { calls++; return fault })
	if !errors.Is(closeOwner(), fault) || closeOwner() != nil || calls != 1 {
		t.Fatalf("closure not retired exactly once: %d", calls)
	}
}

func TestBatch43StageCleanup(t *testing.T) {
	fault := errors.New("synthetic cleanup fault")
	for _, c := range []struct{ input, want error }{{nil, nil}, {fs.ErrNotExist, nil}, {fault, fault}} {
		if got := discardStage(func() error { return c.input }); !errors.Is(got, c.want) {
			t.Fatalf("cleanup = %v want %v", got, c.want)
		}
	}
}
