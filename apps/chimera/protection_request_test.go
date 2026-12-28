// SPDX-License-Identifier: Apache-2.0

package main

import (
	"runtime"
	"strings"
	"testing"
)

const protectionTestProfile = `[Interface]
PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
Address = 10.8.0.2/32
%s
[Peer]
PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
AllowedIPs = %s
Endpoint = 203.0.113.7:51820
`

func protectionProfile(extra, allowed string) string {
	return strings.Replace(strings.Replace(protectionTestProfile, "%s", extra, 1), "%s", allowed, 1)
}

func TestProtectionRequestPreservesPlatformGate(t *testing.T) {
	full := connectionRequest{Config: protectionProfile("DNS = 10.8.0.1", "0.0.0.0/0"), RequireFullTunnel: true, RequireNetguard: true, RequireDNSProtection: true}
	supported := runtime.GOOS == "linux" || runtime.GOOS == "darwin"
	if !supported && unmetProtectionRequest(full) == "" {
		t.Fatal("unsupported platform must retain protected admission gate")
	}
	if supported && unmetProtectionRequest(full) != "" {
		t.Fatalf("full tunnel request rejected: %s", unmetProtectionRequest(full))
	}
	split := connectionRequest{Config: protectionProfile("", "10.8.0.0/24"), RequireFullTunnel: true}
	if unmetProtectionRequest(split) == "" {
		t.Fatal("split profile cannot satisfy full tunnel request")
	}
	noDNS := connectionRequest{Config: protectionProfile("", "0.0.0.0/0"), RequireDNSProtection: true}
	if unmetProtectionRequest(noDNS) == "" {
		t.Fatal("DNS protection needs profile DNS")
	}
}
