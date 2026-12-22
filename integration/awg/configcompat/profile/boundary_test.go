// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package profile

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
)

func TestOfflineProfileContract(t *testing.T) {
	local, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	remote, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	text := func(extra, key, route string) string {
		return fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.77.31.1/24\n%s\n[Peer]\nPublicKey = %s\nAllowedIPs = %s\n", local.PrivateKey, extra, key, route)
	}
	cfg, err := ValidateOrdinaryApplicationProfile(text("", remote.PublicKey, "10.77.31.2/32"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Peers) != 1 || !strings.HasSuffix(cfg.UAPI, "\n\n") {
		t.Fatal("profile contract changed")
	}
	if p, ok := cfg.PeerByKey(cfg.Peers[0].PublicKey); !ok || p.PublicKey != cfg.Peers[0].PublicKey {
		t.Fatal("peer index unavailable")
	}
	plan, err := NetworkPlanForProfile(text("", remote.PublicKey, "10.77.31.2/32"), "chimera0")
	if err != nil || len(plan.Routes) != 1 {
		t.Fatal("ordinary network plan rejected", err)
	}
	raw, err := base64.StdEncoding.DecodeString(remote.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	raw[31] |= 0x80
	for _, bad := range []string{text("PostUp = forbidden", remote.PublicKey, "10.77.31.2/32"), text("", local.PublicKey, "10.77.31.2/32"), text("", base64.StdEncoding.EncodeToString(raw), "10.77.31.2/32"), text("S4 = 65000", remote.PublicKey, "10.77.31.2/32")} {
		if _, err := ParseConfig(bad); err == nil {
			t.Fatal("unsafe profile accepted")
		}
	}
	if _, err := NetworkPlanForProfile(text("", remote.PublicKey, "0.0.0.0/0"), "chimera0"); err == nil {
		t.Fatal("default route admitted to restricted worker")
	}
}

func TestNeutralProfileProjection(t *testing.T) {
	local, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	remote, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	raw := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.77.31.1/24\nDisableCookies = true\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.77.31.2/32\n", local.PrivateKey, remote.PublicKey)
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	model := cfg.Model()
	if !model.BackendExtensions || !strings.Contains(cfg.UAPI, "disable_cookies=true\n") {
		t.Fatal("lost compatibility extension evidence")
	}
	model.Peers[0].AllowedIPs[0] = model.Interface.Addresses[0]
	if cfg.Peers[0].AllowedIPs[0].String() != "10.77.31.2/32" {
		t.Fatal("model mutates legacy configuration")
	}
}
