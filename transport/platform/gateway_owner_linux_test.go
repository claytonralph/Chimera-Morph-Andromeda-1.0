// SPDX-License-Identifier: Apache-2.0

//go:build linux

package platform

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

const fixtureGatewayPolicy = "create table inet chimera_ordinary_gateway\n"
const fixtureGatewayListing = "table inet chimera_ordinary_gateway {\n chain forward { }\n}"

func TestGatewayNetworkOwner(t *testing.T) {
	failure := errors.New("fixture operation failed")
	for _, tc := range []struct {
		name, initial                   string
		fail                            string
		want                            []string
		startErr, cleanupErr, uncertain bool
	}{
		{"normal", "0", "", []string{"read", "create", "snapshot", "enable", "read", "snapshot", "restore", "read", "remove", "absent"}, false, false, false},
		{"already forwarding", "1", "", []string{"read", "create", "snapshot", "read", "snapshot", "remove", "absent"}, false, false, false},
		{"initial read failure", "0", "read", []string{"read"}, true, false, false},
		{"invalid forwarding", "2", "", []string{"read"}, true, false, false},
		{"existing or uncertain table", "0", "create", []string{"read", "create"}, true, false, true},
		{"initial snapshot failure", "0", "initial snapshot", []string{"read", "create", "snapshot"}, true, false, true},
		{"enable failure rollback", "0", "enable", []string{"read", "create", "snapshot", "enable", "snapshot", "restore", "read", "remove", "absent"}, true, false, false},
		{"enable readback rollback", "0", "enable readback", []string{"read", "create", "snapshot", "enable", "read", "snapshot", "restore", "read", "remove", "absent"}, true, false, false},
		{"changed table retained", "0", "changed", []string{"read", "create", "snapshot", "enable", "read", "snapshot"}, false, true, true},
		{"restore failure retains table", "0", "restore", []string{"read", "create", "snapshot", "enable", "read", "snapshot", "restore"}, false, true, true},
		{"restore readback retains table", "0", "restore readback", []string{"read", "create", "snapshot", "enable", "read", "snapshot", "restore", "read"}, false, true, true},
		{"removal failure", "0", "remove", []string{"read", "create", "snapshot", "enable", "read", "snapshot", "restore", "read", "remove"}, false, true, true},
		{"removal not confirmed", "0", "absent", []string{"read", "create", "snapshot", "enable", "read", "snapshot", "restore", "read", "remove", "absent"}, false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := []string{}
			forward := tc.initial
			reads, snaps := 0, 0
			ops := gatewayNetworkOps{
				readForward: func() ([]byte, error) {
					calls = append(calls, "read")
					reads++
					if tc.fail == "read" || (tc.fail == "enable readback" && reads == 2) {
						return nil, failure
					}
					if tc.fail == "restore readback" && reads == 3 {
						return []byte("1\n"), nil
					}
					return []byte(forward + "\n"), nil
				},
				writeForward: func(v []byte) error {
					action := "restore"
					if strings.TrimSpace(string(v)) == "1" {
						action = "enable"
					}
					calls = append(calls, action)
					forward = strings.TrimSpace(string(v))
					if tc.fail == action {
						return failure
					}
					return nil
				},
				create: func() error {
					calls = append(calls, "create")
					if tc.fail == "create" {
						return failure
					}
					return nil
				},
				snapshot: func() (string, error) {
					calls = append(calls, "snapshot")
					snaps++
					if tc.fail == "initial snapshot" && snaps == 1 {
						return "", failure
					}
					if tc.fail == "changed" && snaps == 2 {
						return fixtureGatewayListing + " modified", nil
					}
					return fixtureGatewayListing, nil
				},
				remove: func() error {
					calls = append(calls, "remove")
					if tc.fail == "remove" {
						return failure
					}
					return nil
				},
				absent: func() (bool, error) { calls = append(calls, "absent"); return tc.fail != "absent", nil },
			}
			cleanup, err := acquireGatewayNetwork(fixtureGatewayPolicy, ops)
			if (err != nil) != tc.startErr {
				t.Fatalf("unexpected startup: %v", err)
			}
			if err == nil {
				if cleanup == nil {
					t.Fatal("missing cleanup")
				}
				err = cleanup()
				if (err != nil) != tc.cleanupErr {
					t.Fatalf("unexpected cleanup: %v", err)
				}
				count := len(calls)
				again := cleanup()
				if !errors.Is(again, err) || len(calls) != count {
					t.Fatal("cleanup retry changed retirement result")
				}
			} else if cleanup != nil {
				t.Fatal("failed acquisition returned ownership")
			}
			if errors.Is(err, ErrGatewayCleanupIncomplete) != tc.uncertain || !reflect.DeepEqual(calls, tc.want) {
				t.Fatalf("error %v; calls %v; want %v", err, calls, tc.want)
			}
		})
	}
}

func TestGatewayRejectsNonexclusivePolicyBeforeAnyOperation(t *testing.T) {
	if cleanup, err := acquireGatewayNetwork("add table inet chimera_ordinary_gateway\n", gatewayNetworkOps{}); err == nil || cleanup != nil {
		t.Fatal("nonexclusive policy accepted")
	}
}
func TestGatewayTableAbsenceInventory(t *testing.T) {
	for _, tc := range []struct {
		json            string
		absent, invalid bool
	}{
		{`{"nftables":[{"metainfo":{"json_schema_version":1}}]}`, true, false},
		{`{"nftables":[{"table":{"family":"inet","name":"other"}}]}`, true, false},
		{`{"nftables":[{"table":{"family":"inet","name":"chimera_ordinary_gateway"}}]}`, false, false},
		{`{"nftables":[{"table":{"family":"ip","name":"chimera_ordinary_gateway"}}]}`, true, false},
		{`{"nftables":[{"table":{"family":"inet"}}]}`, false, true},
		{`{"nftables":[{"chain":{}}]}`, false, true},
		{`{}`, false, true}, {`garbage`, false, true},
	} {
		got, err := gatewayTableAbsent(tc.json)
		if got != tc.absent || (err != nil) != tc.invalid {
			t.Errorf("%s: %v %v", tc.json, got, err)
		}
	}
}
func TestDefaultIPv4GatewayEgress(t *testing.T) {
	for _, tc := range []struct{ json, want string }{
		{`[{"dev":"eth0"}]`, "eth0"}, {`[{"dev":"eth0"},{"dev":"eth0"}]`, "eth0"},
		{`[{"dev":"eth0"},{"dev":"eth1"}]`, ""}, {`[{"dev":"lo"}]`, ""}, {`[{"dev":""}]`, ""}, {`[]`, ""}, {`garbage`, ""},
	} {
		got, err := defaultIPv4GatewayEgress(tc.json)
		if got != tc.want || (err != nil) != (tc.want == "") {
			t.Errorf("%s: %q %v", tc.json, got, err)
		}
	}
}

func TestGatewayKeepsForwardingThatOthersUse(t *testing.T) {
	forward, table := "0", true
	release, err := acquireGatewayNetwork(fixtureGatewayPolicy, gatewayNetworkOps{
		readForward:  func() ([]byte, error) { return []byte(forward + "\n"), nil },
		writeForward: func(v []byte) error { forward = strings.TrimSpace(string(v)); return nil },
		create:       func() error { return nil },
		remove:       func() error { table = false; return nil },
		snapshot:     func() (string, error) { return fixtureGatewayListing, nil },
		absent:       func() (bool, error) { return !table, nil },
		shared:       func() bool { return true },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := release(); err != nil || forward != "1" || table {
		t.Fatalf("forwarding %s, table left %v, error %v", forward, table, err)
	}
	if !forwardingShared([]string{"lo", "eth0", "chimera0", "docker0"}, "chimera0") || !forwardingShared([]string{"wg0"}, "chimera0") {
		t.Error("another user of forwarding is not seen")
	}
	if forwardingShared([]string{"lo", "eth0", "ens3", "tun0"}, "tun0") {
		t.Error("the server's own interfaces count as another user")
	}
}
