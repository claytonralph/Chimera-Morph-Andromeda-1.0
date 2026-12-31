// SPDX-License-Identifier: Apache-2.0

package main

import (
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"chimera.dev/chimeraapp/internal/qr"
)

func TestProfileSurvivesQRCodes(t *testing.T) {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	for b.Len() < 3600 {
		b.WriteByte(byte('A' + rand.IntN(50)))
	}
	config := b.String()
	codes, err := profileToQR(config)
	if err != nil || len(codes) < 2 {
		t.Fatal(len(codes), err)
	}
	for _, c := range codes {
		if q, err := qr.Encode([]byte(c)); err != nil || q.Size > 57 {
			t.Fatal("a code is too fine to scan", err)
		}
	}
	mixed := slices.Clone(codes)
	rand.Shuffle(len(mixed), func(i, j int) { mixed[i], mixed[j] = mixed[j], mixed[i] })
	if got, err := profileFromQR(append(mixed, mixed[0])); err != nil || got != config {
		t.Fatal("not the same profile", err)
	}
	if _, err := profileFromQR(codes[1:]); err == nil {
		t.Fatal("a missing code went unnoticed")
	}
	other, _ := profileToQR(config + "x")
	for _, bad := range [][]string{{codes[0], other[1]}, {qrPrefix + "1/1/0/AAAA"}, {qrPrefix + "9/2/0/a"}, {qrPrefix + "1/99999/0/a"}, {qrPrefix}, {"a", "b"}} {
		if _, err := profileFromQR(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	if got, err := profileFromQR([]string{" [Interface]\nx "}); err != nil || got != "[Interface]\nx" {
		t.Fatal(got, err)
	}
}
