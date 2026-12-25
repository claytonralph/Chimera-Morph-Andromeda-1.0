// SPDX-License-Identifier: Apache-2.0

package platform

import (
	"net/netip"
	"testing"

	c "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
)

func TestPlanValidationAndPowerShellQuoting(t *testing.T) {
	p := c.NetworkPlan{Interface: "Chimera ' test", MTU: 1420, Addresses: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}, Routes: []netip.Prefix{netip.MustParsePrefix("10.0.0.2/32")}}
	if e := validate(p); e != nil {
		t.Fatal(e)
	}
	if got := quotePowerShell("x'; Remove-NetRoute; '"); got != "'x''; Remove-NetRoute; '''" {
		t.Fatal(got)
	}
	p.Interface = "bad\nname"
	if validate(p) == nil {
		t.Fatal("control character accepted")
	}
	p.Interface = "chimera"
	p.Routes = append(p.Routes, netip.Prefix{})
	if validate(p) == nil {
		t.Fatal("invalid route accepted")
	}
}
