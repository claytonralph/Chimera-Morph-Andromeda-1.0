// SPDX-License-Identifier: Apache-2.0

package uapiwire

import (
	"bytes"
	"strings"
	"testing"
)

// FuzzReadSetLines: UAPI SET input framing never panics and every accepted
// line is a single line with no NUL bytes.
func FuzzReadSetLines(f *testing.F) {
	f.Add([]byte("private_key=00\nlisten_port=51820\n\n"))
	f.Add([]byte("public_key=aa\nendpoint=192.0.2.1:51820\nallowed_ip=10.0.0.0/8\n\n"))
	f.Add([]byte("\n"))
	f.Add([]byte{0, '\n', '\n'})
	f.Fuzz(func(t *testing.T, in []byte) {
		lines, err := ReadSetLines(bytes.NewReader(in))
		if err != nil {
			return
		}
		for _, l := range lines {
			if strings.ContainsFunc(l, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
				t.Fatalf("unsafe accepted line %q", l)
			}
		}
	})
}

func TestReadSetLinesRejectsControlBytes(t *testing.T) {
	for _, in := range []string{"endpoint=192.0.2.1:1\x00\n\n", "a=b\rc\n\n", "a=\x1b[2J\n\n", "a=b\x7f\n\n"} {
		if _, err := ReadSetLines(strings.NewReader(in)); err == nil {
			t.Fatalf("%q accepted", in)
		}
	}
	if lines, err := ReadSetLines(strings.NewReader("a=b\r\n\r\n")); err != nil || len(lines) != 2 {
		t.Fatalf("CRLF framing rejected: %v %v", lines, err)
	}
}
