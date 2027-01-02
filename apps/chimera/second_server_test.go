// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/base64"
	"path/filepath"
	"strings"
	"testing"

	"chimera.dev/awgadapter"
)

func TestSecondServerNeverFallsAwaySilently(t *testing.T) {
	a := &appServer{serverStorePathOverride: filepath.Join(t.TempDir(), "private", "servers.json"), joinServers: awgadapter.WithSecondServer}
	profile := func(b byte) string {
		key := func(b byte) string {
			return base64.StdEncoding.EncodeToString([]byte(strings.Repeat(string(rune(b)), 32)))
		}
		return "[Interface]\nPrivateKey = " + key(99) + "\nAddress = 10.0.0.2/32\nDNS = 10.0.0.1\n\n[Peer]\nPublicKey = " + key(b) + "\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 0.0.0.0/0"
	}
	one, two := profile(1), profile(2)
	if err := writeServerStore(a.serverStorePath(), serverCollection{Version: 1, Selected: 0, Profiles: []storedServer{{Name: "One", Config: one}, {Name: "Two", Config: two}}}); err != nil {
		t.Fatal(err)
	}
	choose := func(name string) {
		if err := a.saveSettings(appSettings{Hiding: "off", SecondServer: name}); err != nil {
			t.Fatal(err)
		}
	}
	if joined, inside, name, err := a.withSecondServer(one); err != nil || joined != one || inside != one || name != "" {
		t.Fatal("one server is not left alone", err)
	}
	choose("Two")
	if joined, inside, name, err := a.withSecondServer(one); err != nil || joined == one || inside != two || name != "Two" {
		t.Fatal("no second server", err)
	}
	if _, _, _, err := a.withSecondServer(two); err == nil {
		t.Fatal("the same server twice")
	}
	choose("Gone")
	if _, _, _, err := a.withSecondServer(one); err == nil {
		t.Fatal("connects without the second server that was asked for")
	}
	choose("")
	if _, _, _, err := a.withSecondServer(awgadapter.WithSecondServer(one, two)); err == nil {
		t.Fatal("an imported profile chose a second server")
	}
}
