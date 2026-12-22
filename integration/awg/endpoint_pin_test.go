// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"strings"
	"testing"
)

// Every full-tunnel client keeps its configured server endpoint; split-tunnel
// clients and servers keep WireGuard's normal roaming (a server must follow
// its devices).
func TestFullTunnelClientsPinTheServerEndpoint(t *testing.T) {
	full := "[Interface]\nPrivateKey = " + testKey(1) + "\nAddress = 10.0.0.2/24\nListenPort = 51821\nTable = off\n[Peer]\nPublicKey = " + testKey(65) + "\nEndpoint = 172.31.250.1:51820\nAllowedIPs = 0.0.0.0/0\n"
	split := strings.Replace(full, "0.0.0.0/0", "10.0.0.1/32", 1)
	parse := func(text string) Config {
		t.Helper()
		cfg, err := parseConfig(text)
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	server := parse(split)
	server.Interface.Carrier.Role = "server"
	for _, c := range []struct {
		name string
		cfg  Config
		want bool
	}{
		{"full tunnel", parse(full), true},
		{"split tunnel", parse(split), false},
		{"server", server, false},
	} {
		if got := clientPinsEndpoint(c.cfg); got != c.want {
			t.Errorf("%s: pins endpoint %v, want %v", c.name, got, c.want)
		}
	}
}
