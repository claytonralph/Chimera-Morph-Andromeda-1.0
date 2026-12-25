// SPDX-License-Identifier: Apache-2.0

package resourceprobe

import (
	"os"
	"testing"
)

func TestOpenHandles(t *testing.T) {
	before, e := OpenHandles()
	if e != nil {
		t.Fatal(e)
	}
	var files []*os.File
	defer func() {
		for _, f := range files {
			_ = f.Close()
		}
	}()
	for i := 0; i < 64; i++ {
		f, e := os.Open("/dev/null")
		if e != nil {
			t.Fatal(e)
		}
		files = append(files, f)
	}
	after, e := OpenHandles()
	if e != nil {
		t.Fatal(e)
	}
	if after < before+64 {
		t.Fatalf("before=%d after=%d", before, after)
	}
	for _, f := range files {
		if e = f.Close(); e != nil {
			t.Fatal(e)
		}
	}
	files = nil
	final, e := OpenHandles()
	if e != nil {
		t.Fatal(e)
	}
	if final != before {
		t.Fatalf("before=%d final=%d", before, final)
	}
}
func TestProbeDoesNotLeak(t *testing.T) {
	before, e := OpenHandles()
	if e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 1000; i++ {
		if _, e = OpenHandles(); e != nil {
			t.Fatal(e)
		}
	}
	after, e := OpenHandles()
	if e != nil || before != after {
		t.Fatal(before, after, e)
	}
}
