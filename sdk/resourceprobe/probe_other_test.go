//go:build !linux && !windows

// SPDX-License-Identifier: Apache-2.0
package resourceprobe

import (
	"errors"
	"testing"
)

func TestUnsupported(t *testing.T) {
	v, e := OpenHandles()
	if v != 0 || !errors.Is(e, ErrUnsupported) {
		t.Fatal(v, e)
	}
}
