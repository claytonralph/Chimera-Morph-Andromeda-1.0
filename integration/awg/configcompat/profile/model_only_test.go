// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package profile

import (
	"chimera.dev/awgadapter/configcompat/profilefields"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestTypedModelParity(t *testing.T) {
	local, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	remote, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	makeProfile := func(extra, endpoint, route string) string {
		return fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.77.1.1/24\n%s\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = %s\n", local.PrivateKey, extra, remote.PublicKey, endpoint, route)
	}
	cases := []struct {
		name, input   string
		parse, native bool
	}{
		{"ordinary", makeProfile("", "192.0.2.1:51820", "10.77.1.2/32"), true, true},
		{"extension", makeProfile("Jc = 0", "192.0.2.1:51820", "10.77.1.2/32"), true, true},
		{"explicit observation", makeProfile("ChimeraObserver = false", "example.test:51820", "10.77.1.2/32"), true, true},
		{"BOM and CRLF", "\ufeff" + strings.ReplaceAll(makeProfile("", "example.test:51820", "10.77.1.2/32"), "\n", "\r\n"), true, true},
		{"shell hook", makeProfile("PostUp = unsupported", "192.0.2.1:51820", "10.77.1.2/32"), false, false},
		{"duplicate address", makeProfile("Address = 10.77.1.1/32", "192.0.2.1:51820", "10.77.1.2/32"), true, false},
		{"unsupported DNS", makeProfile("DNS = 192.0.2.53", "192.0.2.1:51820", "10.77.1.2/32"), true, false},
		{"split coverage union", makeProfile("", "192.0.2.1:51820", "0.0.0.0/2,64.0.0.0/2"), true, false},
		{"low IPv6 MTU", makeProfile("MTU = 1200", "192.0.2.1:51820", "2001:db8::/64"), true, false},
		{"IPv6 default", makeProfile("", "192.0.2.1:51820", "::/0"), true, false},
		{"overlong endpoint", makeProfile("", strings.Repeat("x", 65536)+":1", "10.77.1.2/32"), false, false},
		{"max wire endpoint", makeProfile("", strings.Repeat("x", 65536-len("endpoint=\n")-len(":1"))+":1", "10.77.1.2/32"), true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			old, oe := ParseConfig(tc.input)
			typed, te := ParseModel(tc.input)
			if (oe == nil) != tc.parse || (te == nil) != tc.parse {
				t.Fatalf("parse mismatch: legacy=%v typed=%v", oe, te)
			}
			if oe == nil && !reflect.DeepEqual(old.Model(), typed) {
				t.Fatal("typed parse changed model")
			}
			for _, defaults := range []bool{false, true} {
				old, oe := ValidateApplicationProfileWithDefaults(tc.input, defaults)
				typed, te := ValidateApplicationModel(tc.input, defaults)
				if (oe == nil) != tc.native || (te == nil) != tc.native {
					t.Fatalf("admission mismatch: legacy=%v typed=%v", oe, te)
				}
				if oe == nil && !reflect.DeepEqual(old.Model(), typed) {
					t.Fatal("typed admission changed model")
				}
			}
		})
	}
}

func TestTypedParseDoesNotBuildWire(t *testing.T) {
	local, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	remote, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	input := fmt.Sprintf("[Interface]\nPrivateKey=%s\nAddress=10.77.1.1/24\n[Peer]\nPublicKey=%s\nAllowedIPs=10.77.1.2/32\n", local.PrivateKey, remote.PublicKey)
	fields, err := profilefields.ParseFields(input, false)
	if err != nil {
		t.Fatal("field parse constructed control data", err)
	}
	translated, err := compileWire(Config{Interface: fields.Interface, Peers: fields.Peers, parsed: fields})
	if err != nil || !strings.HasSuffix(translated.UAPI, "\n\n") || len(translated.Lines) == 0 {
		t.Fatal("wire compiler failed", err)
	}
	if !reflect.DeepEqual(fields.Model(), translated.Model()) {
		t.Fatal("wire compiler changed typed model")
	}
}
