// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	c "chimera.dev/contracts"
)

func applicationHealth(t *testing.T, app *ApplicationManager) (c.Health, error) {
	t.Helper()
	var h c.Health
	err := app.Observe(t.Context(), func(ctx context.Context, g c.Generation, v c.ObservationSource) error {
		var e error
		h, e = v.Health(ctx, g)
		return e
	})
	return h, err
}

func contractConfig(t *testing.T, k, peer KeyPair, src, dst, p int, endpoint string) Config {
	t.Helper()
	text := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.%d/24\nListenPort = %d\nChimeraAllRuntime = false\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.0.0.%d/32\n", k.PrivateKey, src, p, peer.PublicKey, dst)
	if endpoint != "" {
		text += "Endpoint = " + endpoint + "\n"
	}
	cfg, e := ParseConfig(text)
	if e != nil {
		t.Fatal(e)
	}
	return cfg
}

func contractKeys(t *testing.T) (KeyPair, KeyPair) {
	t.Helper()
	a, e := GenerateKeyPair()
	if e != nil {
		t.Fatal(e)
	}
	b, e := GenerateKeyPair()
	if e != nil {
		t.Fatal(e)
	}
	return a, b
}

// Only the platform setup is substituted: the real configured encrypted device,
// core packet hooks, Manager status and Manager teardown remain in the fixture.
func contractLab(t *testing.T, cfg Config) (*ContractBackend, **loopbackPacketDevice) {
	t.Helper()
	m := NewManager(nil)
	var packet *loopbackPacketDevice
	b := &ContractBackend{manager: m, nativeExecution: configuredNativeExecution(cfg), connect: func() error {
		base, core, dev := labDevice(t, cfg)
		packet = base
		m.dev, m.core, m.iface, m.startedAt = dev, core, "lab-memory", time.Now()
		m.cleanup = func() error { return nil }
		m.expectsHandshake = true
		return nil
	}}
	t.Cleanup(func() {
		if e := b.Close(context.Background()); e != nil {
			t.Error(e)
		}
	})
	return b, &packet
}

func dropLine(s, key string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if !strings.HasPrefix(l, key+" ") {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

func replaceValue(s, key, v string) string {
	return strings.Replace(s, key+" = "+valueOf(s, key), key+" = "+v, 1)
}

func valueOf(s, key string) string {
	for _, l := range strings.Split(s, "\n") {
		if v, ok := strings.CutPrefix(l, key+" = "); ok {
			return v
		}
	}
	return ""
}
