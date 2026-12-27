// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"context"
	"strings"
	"testing"

	ng "chimera.dev/netguard"
)

func TestHasDefaultRoute(t *testing.T) {
	head := "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
	lan := "eth0\t0032A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"
	for table, want := range map[string]bool{
		head + lan: false,
		head + lan + "eth0\t00000000\t0132A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n": true,
		head + "wwan0\t00000000\t00000000\t0001\t0\t0\t100\t00000000\t0\t0\t0\n":      true, // no router
		// Half of all addresses is not a way out.
		head + "tun0\t00000000\t00000000\t0001\t0\t0\t0\t00000080\t0\t0\t0\n": false,
	} {
		if hasDefaultRoute(table) != want {
			t.Errorf("want %t for\n%s", want, table)
		}
	}
}

type recordedCommands struct{ all []string }

func (r *recordedCommands) Run(_ context.Context, stdin []byte, cmd string, args ...string) ([]byte, error) {
	r.all = append(r.all, cmd+" "+strings.Join(args, " ")+string(stdin))
	return nil, nil
}

func TestKeepBlockedLeavesTheBarrier(t *testing.T) {
	for _, keep := range []bool{true, false} {
		r := &recordedCommands{}
		o := &fullTunnelOwner{ops: ng.Operations{R: r}, keep: func() bool { return keep }, cfg: ng.Config{Tunnel: "chimera0", RouteIPv4: true,
			Endpoints: []ng.Endpoint{{IP: "192.0.2.1", Port: 51820, Protocol: "udp", Uplink: "eth0"}}}}
		if err := o.close(); err != nil {
			t.Fatal(err)
		}
		if removed := strings.Contains(strings.Join(r.all, "\n"), "nft delete table"); removed == keep {
			t.Errorf("keep %t: %v", keep, r.all)
		}
	}
}
