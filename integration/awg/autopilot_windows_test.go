// SPDX-License-Identifier: Apache-2.0

//go:build windows

package awgadapter

import (
	"net/netip"
	"os"
	"testing"
	"time"

	"chimera.dev/winsecret"
)

// These run on the Windows CI runner: the carrier loaders must accept the
// credential files Autopilot writes, and the ICMP service must work without
// raw sockets.

func TestWindowsAutopilotProbe(t *testing.T) {
	p := &autopilotProbe{target: netip.MustParseAddr("127.0.0.1")}
	const sent = 4
	for range sent {
		p.send()
	}
	deadline := time.Now().Add(5 * time.Second)
	var got []autopilotProbeResult
	for len(got) < sent && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
		got = append(got, p.results()...)
	}
	if len(got) != sent {
		t.Fatalf("%d of %d echoes finished", len(got), sent)
	}
	for _, r := range got {
		if r.lost {
			t.Fatal("ICMP service unavailable")
		}
	}
	p.close()
	p.send() // after close: no-op, no crash
	if p.inFlight.Load() != 0 {
		t.Fatal("an echo was sent after close")
	}
}

// An echo without an answer must not keep the next ones from being sent.
func TestWindowsLostProbeDoesNotBlockTheNext(t *testing.T) {
	p := &autopilotProbe{target: netip.MustParseAddr("192.0.2.1")} // documentation address: nobody answers
	defer p.close()
	for range autopilotProbesInFlight + 5 {
		p.send()
	}
	if n := p.inFlight.Load(); n < 2 || n > autopilotProbesInFlight {
		t.Fatalf("%d echoes under way", n)
	}
}

func TestWindowsNetworkIdentity(t *testing.T) {
	gw, _ := currentNetworkIdentity()
	if gw == "" {
		t.Skip("runner has no IPv4 default route")
	}
	w := watchNetwork("k")
	if len(w.keys()) == 0 {
		t.Fatal("no network keys")
	}
}

func TestWindowsAutopilotCredentialACL(t *testing.T) {
	cfg, err := ParseConfig(autopilotClientProfile(t, "AllowedIPs = 0.0.0.0/0", "DNS = 10.203.71.1"))
	if err != nil {
		t.Fatal(err)
	}
	files, err := writeAutopilotFiles(cfg.Interface.Autopilot)
	if err != nil {
		t.Fatal(err)
	}
	defer files.remove()
	for _, p := range []string{files.ca, files.cert, files.key} {
		f, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		err = winsecret.VerifyOpenedFile(f)
		_ = f.Close()
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
	}
	for _, rung := range []string{"quic", "http3", "tls"} {
		rc, err := autopilotClientRungConfig(cfg, rung, files, 40000, netip.Addr{})
		if err != nil {
			t.Fatal(err)
		}
		if rung == "quic" {
			if _, err := carrierTLS(rc.Interface.Carrier); err != nil {
				t.Fatalf("QUIC loader refused the credentials: %v", err)
			}
		}
	}
	files.remove()
	if _, err := os.Stat(files.dir); !os.IsNotExist(err) {
		t.Fatal("credentials directory left behind")
	}
}
