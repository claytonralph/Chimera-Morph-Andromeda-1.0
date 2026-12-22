// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"flag"
	"io"
	"strings"
	"testing"
)

func TestServerOperationFlags(t *testing.T) {
	for _, tc := range []struct {
		args string
		ok   bool
	}{
		{"", true}, {"--config /tmp/server.conf --gateway off", true},
		{"--check --config /tmp/server.conf", true}, {"--check --interface chimera0", true},
		{"--generate-keys", true}, {"--generate-profile", true},
		{"--init-config --config /tmp/new.conf", true},
		{"--init-direct-config --config /tmp/new.conf --client-public-key public", true},
		{"--init-direct-morph-genome-config --config /tmp/new.conf", true},
		{"--endurance-setup --config /tmp/new.conf --gateway off", true},
		{"--check --endurance-setup", false}, {"--endurance-setup --generate-keys", false},
		{"--init-config --check", false}, {"--generate-keys --generate-profile", false},
		{"--generate-keys --require-continuous-pq", false},
		{"--init-config --require-continuous-pq", false},
		{"--check --gateway auto", false}, {"--check --require-continuous-pq", false},
		{"--check=false", false}, {"--generate-keys=false", false},
		{"--endurance-setup --require-continuous-pq", false},
		{"--init-direct-config --endurance-probe", false},
		{"--init-direct-config --gateway off", false},
		{"--init-config --client-public-key public", false},
	} {
		t.Run(tc.args, func(t *testing.T) {
			f := flag.NewFlagSet("server", flag.ContinueOnError)
			f.SetOutput(io.Discard)
			for _, n := range []string{"check", "generate-keys", "generate-profile", "init-config", "init-direct-config", "init-direct-morph-genome-config", "endurance-setup", "require-continuous-pq", "endurance-probe"} {
				f.Bool(n, false, "")
			}
			for _, n := range []string{"config", "interface", "client-public-key", "gateway", "diagnostic-bundle"} {
				f.String(n, "", "")
			}
			if err := f.Parse(strings.Fields(tc.args)); err != nil {
				t.Fatal(err)
			}
			if err := validateServerOperationFlags(f); (err == nil) != tc.ok {
				t.Fatalf("got %v, want valid=%v", err, tc.ok)
			}
		})
	}
}
