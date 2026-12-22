// SPDX-License-Identifier: Apache-2.0

package profilefields

import (
	"reflect"
	"testing"
)

// FuzzParseFields: the profile parser reads user-supplied text. It must never
// panic, must be deterministic, and anything it accepts must satisfy the
// feature-dependency rules the runtime relies on.
func FuzzParseFields(f *testing.F) {
	k1, p2 := testKey(1), testPublic(2)
	for _, s := range []string{
		"[Interface]\nPrivateKey = " + k1 + "\nAddress = 10.8.0.2/24\n[Peer]\nPublicKey = " + p2 + "\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 10.8.0.1/32\n",
		"[Interface]\nPrivateKey = " + k1 + "\nAddress = 10.8.0.2/24\nChimeraAllRuntime = false\nChimeraMorph = true\nMaxPadding = 64\n[Peer]\nPublicKey = " + p2 + "\nEndpoint = 192.0.2.1:51820\nEndpointPool = 192.0.2.2:51820\nAllowedIPs = 0.0.0.0/0\n",
		"[Interface]\nPrivateKey = " + k1 + "\nListenPort = 51820\nCarrierMode = tls\nCarrierPadding = on\nJc = 4\nJmin = 40\nJmax = 70\nH1 = 1\n[Peer]\nPublicKey = " + p2 + "\nAllowedIPs = 10.0.0.0/8\n",
		"[Interface]\n#comment\nPrivateKey=\n[Peer]\n[Peer]\n",
		"",
	} {
		f.Add(s, false)
		f.Add(s, true)
	}
	f.Fuzz(func(t *testing.T, in string, localDefaults bool) {
		if len(in) > 64<<10 {
			return
		}
		a, errA := ParseFields(in, localDefaults)
		b, errB := ParseFields(in, localDefaults)
		if (errA == nil) != (errB == nil) || (errA == nil && !reflect.DeepEqual(a, b)) {
			t.Fatal("parser is not deterministic")
		}
		if errA == nil {
			if err := a.Interface.InterfaceConfig.ValidateFeatureDependencies(); err != nil {
				t.Fatalf("accepted profile breaks feature rules: %v", err)
			}
		}
	})
}
