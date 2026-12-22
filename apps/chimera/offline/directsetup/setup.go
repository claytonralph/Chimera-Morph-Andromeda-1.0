// SPDX-License-Identifier: Apache-2.0

// Package directsetup shares the ordinary split-tunnel setup parameters between
// the server starter and the desktop quick-connect template. It owns no
// networking, cryptography, packet shaping or backend policy.
package directsetup

import "fmt"

const (
	ServerAddress = "10.203.71.1/24"
	ServerPeer    = "10.203.71.1/32"
	ClientAddress = "10.203.71.2/24"
	ClientPeer    = "10.203.71.2/32"
	Port          = 51820
	MTU           = 1420
	// Every generated profile turns on the complete Chimera runtime, on both
	// the client and the server, so the two sides always match. A profile
	// without any Chimera keys gets the same; explicit choices are respected.
	RuntimeOptions     = "ChimeraAllRuntime = true\n"
	ObservationOptions = RuntimeOptions
)

// ServerStarter creates an explicitly selected ordinary direct configuration.
// A real peer public key must be supplied by the owner before it can start.
func ServerStarter(privateKey string) string {
	return fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s\nListenPort = %d\nMTU = %d\n%s\n[Peer]\nPublicKey = REPLACE_WITH_CLIENT_PUBLIC_KEY\nAllowedIPs = %s\n\n", privateKey, ServerAddress, Port, MTU, ObservationOptions, ClientPeer)
}

// ServerStarterWithRuntime preserves the ordinary split-tunnel setup, with
// explicit opt-in to the existing native Morph and Genome capability.
func ServerStarterWithRuntime(privateKey string) string {
	return fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s\nListenPort = %d\nMTU = %d\n%s\n[Peer]\nPublicKey = REPLACE_WITH_CLIENT_PUBLIC_KEY\nAllowedIPs = %s\n\n", privateKey, ServerAddress, Port, MTU, RuntimeOptions, ClientPeer)
}
