// SPDX-License-Identifier: Apache-2.0

package profileimport

import (
	"strings"
	"testing"

	core "chimera.dev/configengine/profile"
)

func profileText(t *testing.T) string {
	t.Helper()
	a, err := core.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	b, err := core.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return "[Interface]\nPrivateKey = " + a.PrivateKey + "\nAddress = 10.203.71.2/24\n" +
		"[Peer]\nPublicKey = " + b.PublicKey + "\nAllowedIPs = 10.203.71.1/32\nEndpoint = 192.0.2.1:51820\n"
}

func TestImportReturnsTypedModel(t *testing.T) {
	text := profileText(t)
	for name, parse := range map[string]func(string) (core.Config, error){
		"parse":    ParseConfig,
		"app":      ValidateApplicationProfile,
		"ordinary": ValidateOrdinaryApplicationProfile,
	} {
		cfg, err := parse(text)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(cfg.Peers) != 1 || len(cfg.Interface.Addresses) != 1 {
			t.Fatalf("%s: unexpected model %+v", name, cfg)
		}
	}
}

func TestImportRejectsMalformedProfiles(t *testing.T) {
	text := profileText(t)
	for name, bad := range map[string]string{
		"empty":       "",
		"no peer":     text[:strings.Index(text, "[Peer]")],
		"bad key":     strings.Replace(text, "PrivateKey = ", "PrivateKey = x", 1),
		"unknown key": text + "Unknown = 1\n",
	} {
		if _, err := ParseConfig(bad); err == nil {
			t.Errorf("%s profile accepted", name)
		}
	}
}
