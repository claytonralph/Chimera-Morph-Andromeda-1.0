// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Original Chimera contribution.
package platform

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
)

// ErrGatewayCleanupIncomplete requires operator reconciliation before replacement.
var ErrGatewayCleanupIncomplete = errors.New("gateway ownership or cleanup unconfirmed; operator reconciliation required")

const gatewayTable = "chimera_ordinary_gateway"
const gatewayForwardPath = "/proc/sys/net/ipv4/ip_forward"

type gatewayNetworkOps struct {
	readForward    func() ([]byte, error)
	writeForward   func([]byte) error
	create, remove func() error
	snapshot       func() (string, error)
	absent         func() (bool, error)
	// shared reports that something else here forwards traffic too.
	shared func() bool
}

// acquireGatewayNetwork is the existing server owner's narrow network
// transaction. It owns only an exclusively created table. An ambiguous create
// failure cannot be followed by deletion of a table that might belong to another
// administrator. Retain the table if restoring forwarding fails.
func acquireGatewayNetwork(policy string, ops gatewayNetworkOps) (func() error, error) {
	if !strings.HasPrefix(policy, "create table inet "+gatewayTable+"\n") {
		return nil, errors.New("gateway requires exclusive table creation")
	}
	previous, err := ops.readForward()
	if err != nil {
		return nil, err
	}
	original := strings.TrimSpace(string(previous))
	if original != "0" && original != "1" {
		return nil, errors.New("invalid IPv4 forwarding readback")
	}
	if err := ops.create(); err != nil {
		return nil, errors.Join(ErrGatewayCleanupIncomplete, err)
	}
	// Store a stateless table listing so later cleanup never deletes a table
	// that has observably changed. This is not a defence against a concurrent
	// privileged administrator racing the check and deletion.
	owned, err := ops.snapshot()
	if err != nil || !strings.HasPrefix(strings.TrimSpace(owned), "table inet "+gatewayTable+" {") {
		return nil, errors.Join(ErrGatewayCleanupIncomplete, err, errors.New("created table readback unavailable"))
	}
	forwardingAttempted := false
	retired := false
	var result error
	cleanup := func() error {
		if retired {
			return result
		}
		retired = true
		current, e := ops.snapshot()
		if e != nil || current != owned {
			result = errors.Join(ErrGatewayCleanupIncomplete, e, errors.New("owned gateway table readback changed"))
			return result
		}
		// Docker or another VPN that started later relies on forwarding being on.
		if forwardingAttempted && original == "0" && (ops.shared == nil || !ops.shared()) {
			if e := ops.writeForward(previous); e != nil {
				result = errors.Join(ErrGatewayCleanupIncomplete, e)
				return result
			}
			actual, e := ops.readForward()
			if e != nil || strings.TrimSpace(string(actual)) != original {
				result = errors.Join(ErrGatewayCleanupIncomplete, e, errors.New("forwarding restoration readback failed"))
				return result
			}
		}
		if e := ops.remove(); e != nil {
			result = errors.Join(ErrGatewayCleanupIncomplete, e)
			return result
		}
		absent, e := ops.absent()
		if e != nil || !absent {
			result = errors.Join(ErrGatewayCleanupIncomplete, e, errors.New("gateway table removal not confirmed"))
		}
		return result
	}
	if original == "0" {
		forwardingAttempted = true
		if e := ops.writeForward([]byte("1\n")); e != nil {
			return nil, errors.Join(e, cleanup())
		}
	}
	actual, e := ops.readForward()
	if e != nil || strings.TrimSpace(string(actual)) != "1" {
		return nil, errors.Join(e, errors.New("IPv4 forwarding not confirmed"), cleanup())
	}
	return cleanup, nil
}

// IPv4GatewayServicePolicy retains the existing server gateway rule shape.
// This only renders a candidate; it grants no activation authority.
// servicePorts are the server's own services inside the tunnel (TCP and UDP),
// beyond DNS: the post-quantum key exchange and the endurance probe.
func IPv4GatewayServicePolicy(tunnel, egress string, peers []netip.Addr, servicePorts ...uint16) (string, error) {
	policy, err := IPv4GatewayPolicy(tunnel, egress, peers)
	if err != nil {
		return "", err
	}
	drop := fmt.Sprintf("add rule inet %s input iifname %q drop\n", gatewayTable, tunnel)
	if !strings.Contains(policy, drop) {
		return "", errors.New("unexpected gateway policy shape")
	}
	allow := fmt.Sprintf("add rule inet %s input iifname %q ct state { established, related } accept\n", gatewayTable, tunnel) +
		fmt.Sprintf("add rule inet %s input iifname %q icmp type echo-request accept\n", gatewayTable, tunnel) +
		fmt.Sprintf("add rule inet %s input iifname %q meta l4proto { tcp, udp } th dport 53 accept\n", gatewayTable, tunnel)
	for _, port := range servicePorts {
		if port != 0 {
			allow += fmt.Sprintf("add rule inet %s input iifname %q meta l4proto { tcp, udp } th dport %d accept\n", gatewayTable, tunnel, port)
		}
	}
	return strings.Replace(policy, drop, allow+drop, 1), nil
}

// DefaultIPv4GatewayEgress uses the existing bounded, trusted platform runner.
// Explicit egress selection is still needed where the default route is ambiguous.
func DefaultIPv4GatewayEgress() (string, error) {
	run, err := newTrustedLinuxIPRunner()
	if err != nil {
		return "", err
	}
	out, err := run("-4", "-j", "route", "show", "default")
	if err != nil {
		return "", err
	}
	return defaultIPv4GatewayEgress(out)
}
func defaultIPv4GatewayEgress(out string) (string, error) {
	var routes []struct {
		Dev string `json:"dev"`
	}
	if json.Unmarshal([]byte(out), &routes) != nil || len(routes) == 0 {
		return "", errors.New("no IPv4 default route; pass -gateway <egress interface>")
	}
	egress := routes[0].Dev
	if !gatewayInterfaceName(egress) || egress == "lo" {
		return "", errors.New("invalid default gateway egress")
	}
	for _, route := range routes {
		if route.Dev != egress {
			return "", errors.New("ambiguous IPv4 default egress; pass -gateway <egress interface>")
		}
	}
	return egress, nil
}

// AcquireOrdinaryIPv4Gateway performs the existing application-owned gateway
// transaction, through trusted platform tools only. The caller must already
// own the admitted server session and its ordinary gateway authority. No
// protected-carrier, PQ or native admission gate is granted by this function.
// Call the returned cleanup exactly once after retiring dependent DNS workers.
func AcquireOrdinaryIPv4Gateway(tunnel, egress string, peers []netip.Addr, servicePorts ...uint16) (func() error, error) {
	cleanup, _, err := AcquireOrdinaryGateway(tunnel, egress, peers, nil, servicePorts...)
	return cleanup, err
}

// AcquireOrdinaryGateway is the same for devices that also have an IPv6
// address in the tunnel. A server that cannot forward IPv6 still serves IPv4;
// noIPv6 then says why.
func AcquireOrdinaryGateway(tunnel, egress string, peers, peers6 []netip.Addr, servicePorts ...uint16) (cleanup func() error, noIPv6, err error) {
	policy, err := IPv4GatewayServicePolicy(tunnel, egress, peers, servicePorts...)
	if err != nil {
		return nil, nil, err
	}
	if policy, err = withIPv6Peers(policy, tunnel, egress, peers6); err != nil {
		return nil, nil, err
	}
	shared := func() bool { return hostForwardingShared(tunnel) }
	cleanup, err = acquireIPv4GatewayPolicy(policy, shared)
	if err != nil || len(peers6) == 0 {
		return cleanup, nil, err
	}
	undo6, noIPv6 := acquireIPv6Forwarding(nativeIPv6ForwardOps(shared))
	if noIPv6 != nil {
		return cleanup, noIPv6, nil
	}
	table := cleanup
	return func() error {
		// Forwarding first: the table keeps the tunnel closed until it is off.
		if err := undo6(); err != nil {
			return errors.Join(ErrGatewayCleanupIncomplete, err, table())
		}
		return table()
	}, nil, nil
}

func acquireIPv4GatewayPolicy(policy string, shared func() bool) (func() error, error) {
	mutate, err := newTrustedLinuxToolRunnerInput("nft", policy)
	if err != nil {
		return nil, err
	}
	observe, err := newTrustedLinuxToolRunner("nft")
	if err != nil {
		return nil, err
	}
	return acquireGatewayNetwork(policy, gatewayNetworkOps{
		readForward:  func() ([]byte, error) { return os.ReadFile(gatewayForwardPath) },
		writeForward: func(v []byte) error { return os.WriteFile(gatewayForwardPath, v, 0o644) },
		create:       func() error { _, err := mutate("-f", "-"); return err },
		remove:       func() error { _, err := observe("delete", "table", "inet", gatewayTable); return err },
		snapshot:     func() (string, error) { return observe("-s", "-n", "-a", "list", "table", "inet", gatewayTable) },
		absent: func() (bool, error) {
			out, err := observe("-j", "list", "tables")
			if err != nil {
				return false, err
			}
			return gatewayTableAbsent(out)
		},
		shared: shared,
	})
}

func hostForwardingShared(tunnel string) bool {
	interfaces, err := net.Interfaces()
	if err != nil {
		return true
	}
	names := make([]string, 0, len(interfaces))
	for _, i := range interfaces {
		names = append(names, i.Name)
	}
	return forwardingShared(names, tunnel)
}

// forwardingShared reports whether one of the interfaces belongs to software
// that forwards traffic: containers, virtual machines or another VPN.
func forwardingShared(interfaces []string, tunnel string) bool {
	for _, name := range interfaces {
		if name == tunnel {
			continue
		}
		for _, prefix := range []string{"docker", "br-", "veth", "podman", "cni", "flannel", "cali", "lxc", "lxd", "incus", "virbr", "wg", "awg", "amn", "tun", "tap", "ppp", "ipsec"} {
			if strings.HasPrefix(name, prefix) {
				return true
			}
		}
	}
	return false
}

func gatewayTableAbsent(out string) (bool, error) {
	// The inventory is JSON, not an error string from a missing-table lookup.
	// Reject malformed or incomplete inventories rather than guessing absence.
	var inventory struct {
		NFTables []json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal([]byte(out), &inventory) != nil || inventory.NFTables == nil {
		return false, errors.New("gateway table inventory unavailable")
	}
	for _, entry := range inventory.NFTables {
		var record map[string]json.RawMessage
		if json.Unmarshal(entry, &record) != nil || len(record) != 1 {
			return false, errors.New("invalid gateway table inventory")
		}
		if _, ok := record["metainfo"]; ok {
			continue
		}
		raw, ok := record["table"]
		if !ok {
			return false, errors.New("unexpected gateway table inventory record")
		}
		var table struct {
			Family string `json:"family"`
			Name   string `json:"name"`
		}
		if json.Unmarshal(raw, &table) != nil || table.Family == "" || table.Name == "" {
			return false, errors.New("invalid gateway table identity")
		}
		if table.Family == "inet" && table.Name == gatewayTable {
			return false, nil
		}
	}
	return true, nil
}
