// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"strings"
	"testing"
)

func TestStandaloneKeygenFlags(t *testing.T) {
	for _, tc := range []struct {
		args string
		ok   bool
	}{
		{"", true}, {"--require-continuous-pq", true}, {"--keygen", true},
		{"--keygen=false", false}, {"--keygen --require-continuous-pq", false},
		{"--keygen --profile-editor", false}, {"--keygen --no-browser", false},
	} {
		f := flag.NewFlagSet("desktop", flag.ContinueOnError)
		for _, n := range []string{"keygen", "require-continuous-pq", "profile-editor", "no-browser"} {
			f.Bool(n, false, "")
		}
		if err := f.Parse(strings.Fields(tc.args)); err != nil {
			t.Fatal(err)
		}
		if err := validateStandaloneKeygen(f); (err == nil) != tc.ok {
			t.Fatalf("%q: %v", tc.args, err)
		}
	}
}
