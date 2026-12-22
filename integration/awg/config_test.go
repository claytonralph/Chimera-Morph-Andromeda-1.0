// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"encoding/base64"
	"strconv"
	"strings"
	"testing"
)

func testKey(seed byte) string {
	b := make([]byte, 32)
	for i := range b {
		b[i] = seed + byte(i)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func TestParseConfigBuildsCoreValidatedUAPI(t *testing.T) {
	text := "[Interface]\nPrivateKey = " + testKey(1) + "\nAddress = 10.203.71.2/24\nListenPort = 51821\nMTU = 1420\nChimeraMorph = true\nChimeraTiming = true\nChimeraTimingJitterUS = 50\n\n[Peer]\nPublicKey = " + testKey(65) + "\nEndpoint = 127.0.0.1:51820\nAllowedIPs = 10.203.71.1/32\nPersistentKeepalive = 25\n"
	cfg, err := ParseConfig(text)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(cfg.UAPI, "\n\n") {
		t.Fatalf("UAPI request lacks blank terminator: %q", cfg.UAPI)
	}
	if !strings.Contains(cfg.UAPI, "listen_port=51821\n") {
		t.Fatalf("listen port missing: %q", cfg.UAPI)
	}
	if !strings.Contains(cfg.UAPI, "allowed_ip=10.203.71.1/32\n") {
		t.Fatalf("allowed IP missing: %q", cfg.UAPI)
	}
	if len(cfg.Lines) == 0 || cfg.Lines[len(cfg.Lines)-1] != "" {
		t.Fatal("Core parser lines lack terminating blank record")
	}
	if !cfg.Interface.ChimeraMorph || !cfg.Interface.ChimeraTiming {
		t.Fatal("Chimera options were not parsed")
	}
}

func TestDefaultRouteSelectsFullTunnel(t *testing.T) {
	text := "[Interface]\nPrivateKey = " + testKey(1) + "\nAddress = 10.0.0.2/24\n[Peer]\nPublicKey = " + testKey(65) + "\nAllowedIPs = 0.0.0.0/0\n"
	cfg, err := ParseConfig(text)
	if err != nil || !fullTunnelRequested(cfg) {
		t.Fatal("default route must select full tunnel", err)
	}
	if p := nativeNetworkPlan("chimera0", cfg); len(p.Routes) != 0 {
		t.Fatal("default route must never enter the main table", p.Routes)
	}
}

func TestRejectsShellHooksAndUnknownKeys(t *testing.T) {
	base := "[Interface]\nPrivateKey = " + testKey(1) + "\nAddress = 10.0.0.2/24\n"
	if _, err := ParseConfig(base + "PostUp = touch /tmp/pwned\n[Peer]\nPublicKey = " + testKey(65) + "\nAllowedIPs = 10.0.0.1/32\n"); err == nil {
		t.Fatal("shell hook unexpectedly accepted")
	}
	if _, err := ParseConfig(base + "UnknownThing = true\n[Peer]\nPublicKey = " + testKey(65) + "\nAllowedIPs = 10.0.0.1/32\n"); err == nil {
		t.Fatal("unknown key unexpectedly accepted")
	}
}

func TestRejectsMalformedKeysAndEndpoints(t *testing.T) {
	text := "[Interface]\nPrivateKey = invalid\nAddress = 10.0.0.2/24\n[Peer]\nPublicKey = " + testKey(65) + "\nEndpoint = 127.0.0.1:nope\nAllowedIPs = 10.0.0.1/32\n"
	if _, err := ParseConfig(text); err == nil {
		t.Fatal("invalid key/endpoint unexpectedly accepted")
	}
}

func TestAWGSpecificFieldsStayAtBackendBoundary(t *testing.T) {
	text := "[Interface]\nPrivateKey = " + testKey(1) + "\nAddress = 10.0.0.2/24\nJc = 3\nJmin = 16\nJmax = 64\nS1 = 8\nI1 = <b 0x01020304>\n[Peer]\nPublicKey = " + testKey(65) + "\nAllowedIPs = 10.0.0.1/32\n"
	cfg, err := ParseConfig(text)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cfg.UAPI, "jc=3\n") || !strings.Contains(cfg.UAPI, "i1=<b 0x01020304>\n") {
		t.Fatalf("AWG backend fields missing from backend UAPI: %q", cfg.UAPI)
	}
	for _, line := range cfg.Lines {
		if strings.HasPrefix(line, "jc=") || strings.HasPrefix(line, "i1=") {
			t.Fatalf("backend-only field leaked into Core standard UAPI validation: %q", line)
		}
	}
}

func TestTableOffDisablesAutomaticRoutes(t *testing.T) {
	text := "[Interface]\nPrivateKey = " + testKey(1) + "\nAddress = 10.0.0.2/24\nTable = off\n[Peer]\nPublicKey = " + testKey(65) + "\nAllowedIPs = 10.0.0.1/32\n"
	cfg, err := ParseConfig(text)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Interface.AutoRoutes {
		t.Fatal("Table=off must disable automatic routes")
	}
}

func TestRejectsUnsupportedConfigPersistence(t *testing.T) {
	text := "[Interface]\nPrivateKey = " + testKey(1) + "\nAddress = 10.0.0.2/24\nSaveConfig = true\n[Peer]\nPublicKey = " + testKey(65) + "\nAllowedIPs = 10.0.0.1/32\n"
	if _, err := ParseConfig(text); err == nil {
		t.Fatal("SaveConfig=true should be rejected")
	}
}

func TestRejectsPeerBeforeInterfaceAndInvalidJunkRange(t *testing.T) {
	peerFirst := "[Peer]\nPublicKey = " + testKey(65) + "\nAllowedIPs = 10.0.0.1/32\n[Interface]\nPrivateKey = " + testKey(1) + "\nAddress = 10.0.0.2/24\n"
	if _, err := ParseConfig(peerFirst); err == nil {
		t.Fatal("Peer before Interface should be rejected")
	}
	badRange := "[Interface]\nPrivateKey = " + testKey(1) + "\nAddress = 10.0.0.2/24\nJmin = 64\nJmax = 16\n[Peer]\nPublicKey = " + testKey(65) + "\nAllowedIPs = 10.0.0.1/32\n"
	if _, err := ParseConfig(badRange); err == nil {
		t.Fatal("Jmin greater than Jmax should be rejected")
	}
}

func TestRejectsExcessiveAllowedIPPrefixes(t *testing.T) {
	var b strings.Builder
	b.WriteString("[Interface]\nPrivateKey = " + testKey(1) + "\nAddress = 10.0.0.2/24\n[Peer]\nPublicKey = " + testKey(65) + "\nAllowedIPs = ")
	for i := 0; i <= maxAllowedPrefixes; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString("10.1.")
		b.WriteString(strconv.Itoa(i / 256))
		b.WriteString(".")
		b.WriteString(strconv.Itoa(i % 256))
		b.WriteString("/32")
	}
	if _, err := ParseConfig(b.String()); err == nil {
		t.Fatal("excessive AllowedIPs should be rejected")
	}
}

func TestRejectsInterfaceDefaultAndHalfDefaultRoutes(t *testing.T) {
	for _, tc := range []struct{ addr, allowed string }{
		{"10.0.0.2/0", "10.0.0.1/32"},
	} {
		text := "[Interface]\nPrivateKey = " + testKey(1) + "\nAddress = " + tc.addr + "\n[Peer]\nPublicKey = " + testKey(65) + "\nAllowedIPs = " + tc.allowed + "\n"
		if _, err := ParseConfig(text); err == nil {
			t.Fatal("unsafe lab route accepted")
		}
	}
}
