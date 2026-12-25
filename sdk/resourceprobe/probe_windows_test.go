// SPDX-License-Identifier: Apache-2.0

package resourceprobe

import (
	"os"
	"testing"
)

func TestWindowsProcessHandles(t *testing.T) {
	before, err := OpenHandles()
	if err != nil || before == 0 {
		t.Fatal(before, err)
	}
	var files []*os.File
	defer func() {
		for _, f := range files {
			_ = f.Close()
		}
	}()
	for i := 0; i < 32; i++ {
		f, err := os.Open(os.DevNull)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	after, err := OpenHandles()
	if err != nil || after < before+16 {
		t.Fatal(before, after, err)
	}
}
