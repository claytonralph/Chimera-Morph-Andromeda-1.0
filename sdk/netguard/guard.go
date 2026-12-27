// SPDX-License-Identifier: Apache-2.0

// Package netguard implements the fail-closed policy for Chimera's Linux VPN.
// The nftables output-hook rule persists after the controlling process exits.
// Route and DNS configuration are separate from the packet-filter barrier.
package netguard

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const Table = "chimera_guard"
const DefaultRouteTable = 11806
const DefaultTransportPriority = 11800
const DefaultTunnelPriority = 11810

// DefaultUnreachablePriority stops packets to a transport endpoint that the
// main table cannot route. They would otherwise fall through to the tunnel.
const DefaultUnreachablePriority = 11805

var interfaceName = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)

// Only the exact iproute2 table-absence diagnostic is an empty route table.
// An unrelated failure that also mentions FIB must remain fatal.
var missingRouteTable = regexp.MustCompile(`(?i)^(?:Error: )?(?:(?:ipv4|ipv6): )?FIB table does not exist\.?(?:\r?\nDump terminated)?$`)

// Endpoint identifies an exact physical-network exception. No CIDR/wildcards
// or hostname resolution is allowed; DNS must never be needed to lift the guard.
type Endpoint struct {
	IP       string `json:"ip"`
	Port     uint16 `json:"port"`
	Protocol string `json:"protocol"` // tcp or udp
	Uplink   string `json:"uplink"`   // physical interface name; empty while no network leads there
}

type Config struct {
	Tunnel       string     `json:"tunnel"`
	TransportUID int        `json:"transport_uid"`
	Endpoints    []Endpoint `json:"endpoints"`
	DNS          []string   `json:"dns,omitempty"` // resolved routed through the VPN
	RouteIPv4    bool       `json:"route_ipv4"`
	RouteIPv6    bool       `json:"route_ipv6"`
	AllowDHCP    bool       `json:"allow_dhcp,omitempty"`
	FullTunnel   bool       `json:"full_tunnel,omitempty"` // all application traffic; without RouteIPv6, IPv6 is blocked
	DNSMode      string     `json:"dns_mode,omitempty"`    // resolved (default) or administrator-owned static resolver
}

func (c Config) Validate() error {
	if !interfaceName.MatchString(c.Tunnel) || c.Tunnel == "lo" {
		return errors.New("tunnel must be a Linux interface name other than lo")
	}
	// transport_uid 0 is the all-in-one root application: its own carrier and
	// backend sockets are the transport. A dedicated UID (1..60000) remains
	// the narrower choice for the separately supervised service.
	if c.TransportUID < 0 || c.TransportUID > 60000 {
		return errors.New("transport_uid must be 0 (in-process application) or a dedicated UID 1..60000")
	}
	if len(c.Endpoints) == 0 || len(c.Endpoints) > 32 {
		return errors.New("require 1..32 exact transport endpoints")
	}
	if !c.RouteIPv4 && !c.RouteIPv6 {
		return errors.New("at least one tunnel IP family must be routed; both families remain guarded")
	}
	if c.DNSMode != "" && c.DNSMode != "resolved" && c.DNSMode != "static" {
		return errors.New("unknown DNS mode")
	}
	if c.DNSMode == "static" && !c.FullTunnel {
		return errors.New("static DNS mode requires full_tunnel")
	}
	if c.FullTunnel && (!c.RouteIPv4 || c.AllowDHCP || len(c.DNS) == 0) {
		return errors.New("full_tunnel requires IPv4 routing, no DHCP exception and VPN DNS")
	}
	seen := make(map[string]bool)
	reachable := false
	for _, e := range c.Endpoints {
		ip, err := netip.ParseAddr(e.IP)
		if err != nil || ip.Is4In6() || ip.IsUnspecified() || ip.IsLoopback() || !ip.IsGlobalUnicast() || ip.Zone() != "" {
			return fmt.Errorf("transport endpoint must be a literal unicast non-loopback IP: %q", e.IP)
		}
		if e.IP != ip.String() {
			return fmt.Errorf("use canonical IP spelling: %q", e.IP)
		}
		if e.Uplink != "" {
			if !interfaceName.MatchString(e.Uplink) || e.Uplink == "lo" || e.Uplink == c.Tunnel {
				return fmt.Errorf("invalid physical uplink %q", e.Uplink)
			}
			reachable = true
		}
		if e.Port == 0 || (e.Protocol != "tcp" && e.Protocol != "udp") {
			return fmt.Errorf("invalid endpoint protocol/port for %s", e.IP)
		}
		key := fmt.Sprintf("%s/%d/%s/%s", e.IP, e.Port, e.Protocol, e.Uplink)
		if seen[key] {
			return fmt.Errorf("duplicate endpoint %s", key)
		}
		seen[key] = true
	}
	if !reachable {
		return errors.New("no transport endpoint has a physical uplink")
	}
	if len(c.DNS) > 4 {
		return errors.New("at most four VPN DNS IP addresses")
	}
	dnsseen := make(map[string]bool)
	for _, s := range c.DNS {
		ip, err := netip.ParseAddr(s)
		if err != nil || ip.IsUnspecified() || !ip.IsGlobalUnicast() || ip.Zone() != "" || ip.Is4In6() || ip.String() != s || ip.IsLoopback() {
			return fmt.Errorf("DNS must be a canonical non-loopback literal IP: %q", s)
		}
		if ip.Is4() && !c.RouteIPv4 || ip.Is6() && !c.RouteIPv6 {
			return fmt.Errorf("DNS family is not routed through tunnel: %s", s)
		}
		if c.FullTunnel {
			for _, e := range c.Endpoints {
				if e.IP == s {
					return errors.New("VPN DNS must not overlap physical endpoint route")
				}
			}
		}
		if dnsseen[s] {
			return errors.New("duplicate DNS address")
		}
		dnsseen[s] = true
	}
	return nil
}

// RenderNft builds a single atomic nft -f batch. The OUTPUT hook has an
// explicit drop policy covering IPv4 and IPv6 even if RouteIPv6 is false.
// Priority -50 evaluates after dstnat, so a local redirect cannot evade it.
func (c Config) RenderNft() (string, error) {
	if err := c.Validate(); err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "add table inet %s\n", Table)
	fmt.Fprintf(&b, "add chain inet %s output { type filter hook output priority -50; policy drop; }\n", Table)
	fmt.Fprintf(&b, "add rule inet %s output oifname \"lo\" accept\n", Table)
	if c.FullTunnel && !c.RouteIPv6 {
		fmt.Fprintf(&b, "add rule inet %s output oifname \"%s\" meta nfproto ipv4 accept\n", Table, c.Tunnel)
	} else {
		fmt.Fprintf(&b, "add rule inet %s output oifname \"%s\" accept\n", Table, c.Tunnel)
	}
	if c.permitsNeighbourDiscovery() {
		// IPv6 neighbors need kernel-generated NDP for physical edge reachability.
		fmt.Fprintf(&b, "add rule inet %s output ip6 nexthdr ipv6-icmp icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept\n", Table)
	}
	// Optional DHCP supports lease-renewals without permitting ordinary DNS or
	// application egress. Operators can leave this off for a stricter barrier.
	if c.AllowDHCP {
		fmt.Fprintf(&b, "add rule inet %s output udp sport 68 udp dport 67 ip daddr 255.255.255.255 accept\n", Table)
		fmt.Fprintf(&b, "add rule inet %s output udp sport 546 udp dport 547 ip6 daddr ff02::1:2 accept\n", Table)
	}
	for _, e := range c.Endpoints {
		if e.Uplink == "" {
			continue
		}
		family := "ip"
		if strings.Contains(e.IP, ":") {
			family = "ip6"
		}
		fmt.Fprintf(&b, "add rule inet %s output meta skuid %d oifname \"%s\" %s daddr %s %s dport %d accept\n", Table, c.TransportUID, e.Uplink, family, e.IP, e.Protocol, e.Port)
	}
	return b.String(), nil
}

// permitsNeighbourDiscovery: IPv6 cannot reach a router, and so the server,
// without it. A full tunnel to IPv4 addresses only has no use for it.
func (c Config) permitsNeighbourDiscovery() bool {
	if !c.FullTunnel {
		return true
	}
	for _, e := range c.Endpoints {
		if familyFlag(e.IP) == "-6" {
			return true
		}
	}
	return false
}

type Runner interface {
	Run(context.Context, []byte, string, ...string) ([]byte, error)
}
type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, input []byte, cmd string, args ...string) ([]byte, error) {
	path, err := ResolveToolPath(cmd)
	if err != nil {
		return nil, err
	}
	c := exec.CommandContext(ctx, path, args...)
	c.Stdin = bytes.NewReader(input)
	// Machine-parsed tool output must not depend on the caller locale.
	c.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C"}
	b, e := c.CombinedOutput()
	if e != nil {
		return b, fmt.Errorf("%s %v: %w: %s", cmd, args, e, strings.TrimSpace(string(b)))
	}
	return b, nil
}

// Operations carry out privileged changes through Runner. They are testable
// without touching host networking. The firewall barrier is installed first.
type Operations struct {
	R       Runner
	Context context.Context
}

func (o Operations) run(stdin []byte, cmd string, args ...string) (string, error) {
	ctx := o.Context
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	b, err := o.R.Run(ctx, stdin, cmd, args...)
	return string(b), err
}
func (o Operations) guardExists() (bool, error) {
	_, err := o.run(nil, "nft", "list", "table", "inet", Table)
	if err == nil {
		return true, nil
	}
	// Do not interpret all failures as table absence (permission denied, missing
	// binary, etc). Inspect nft's structured stderr cautiously.
	if strings.Contains(err.Error(), "No such file or directory") && !strings.Contains(err.Error(), "exec:") {
		return false, nil
	}
	return false, fmt.Errorf("cannot establish existing nft guard status: %w", err)
}
func (o Operations) GuardPresent() (bool, error) { return o.guardExists() }

func (o Operations) InstallGuard(c Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	exists, err := o.guardExists()
	if err != nil {
		return err
	}
	if exists {
		return errors.New("Chimera firewall table already exists, refusing to overwrite live protection")
	}
	rules, err := c.RenderNft()
	if err != nil {
		return err
	}
	_, err = o.run([]byte(rules), "nft", "-f", "-")
	return err
}

// Linux iproute2 can return exit status 2 when the requested routing table
// has never been created. Only that exact absence is an empty table: do not
// swallow permission, syntax, exec, or other routing failures.
func (o Operations) routeTableContents(family string) (string, error) {
	text, err := o.run(nil, "ip", family, "route", "show", "table", strconv.Itoa(DefaultRouteTable))
	if err != nil && missingRouteTable.MatchString(strings.TrimSpace(text)) {
		return "", nil
	}
	return text, err
}

// Match exactly the shape installed by Routes, while accepting iproute2's
// omission of the /32 or /128 mask when it prints host destinations.
func transportRuleDestination(line string) (string, bool) {
	f := strings.Fields(line)
	if len(f) != 7 || f[0] != strconv.Itoa(DefaultTransportPriority)+":" ||
		f[1] != "from" || f[2] != "all" || f[3] != "to" ||
		f[5] != "lookup" || f[6] != "main" {
		return "", false
	}
	return f[4], true
}

// Conservative reserved-rule checks: never overwrite arbitrary host policy.
func (o Operations) checkRules(family string) error {
	s, err := o.run(nil, "ip", family, "rule", "show")
	if err != nil {
		return err
	}
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		for _, p := range []int{DefaultTransportPriority, DefaultUnreachablePriority, DefaultTunnelPriority} {
			if strings.HasPrefix(line, strconv.Itoa(p)+":") {
				return fmt.Errorf("reserved ip rule priority %d already in use: %s", p, line)
			}
		}
	}
	s, err = o.routeTableContents(family)
	if err != nil {
		return err
	}
	if strings.TrimSpace(s) != "" {
		return fmt.Errorf("routing table %d already in use", DefaultRouteTable)
	}
	return nil
}

// needsIPv6Rules reports whether this policy could have installed an IPv6
// routing or endpoint-bypass rule. On IPv4-only kernels, even querying
// `ip -6 rule show` may fail with EAFNOSUPPORT. The nft inet guard still
// blocks all unapproved egress, independent of this routing selection.
func (c Config) needsIPv6Rules() bool {
	if c.RouteIPv6 {
		return true
	}
	for _, endpoint := range c.Endpoints {
		if familyFlag(endpoint.IP) == "-6" {
			return true
		}
	}
	return false
}

func (c Config) ruleFamilies() []string {
	if c.needsIPv6Rules() {
		return []string{"-4", "-6"}
	}
	return []string{"-4"}
}

func familyFlag(ip string) string {
	if strings.Contains(ip, ":") {
		return "-6"
	}
	return "-4"
}
func hostPrefix(ip string) string {
	if strings.Contains(ip, ":") {
		return ip + "/128"
	}
	return ip + "/32"
}
func (o Operations) Routes(c Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	exists, err := o.guardExists()
	if err != nil {
		return err
	}
	if !exists {
		return errors.New("firewall barrier must be installed before routing")
	}
	if err := o.VerifyGuardPolicy(c); err != nil {
		return fmt.Errorf("routing refused: %w", err)
	}
	for _, family := range c.ruleFamilies() {
		if err := o.checkRules(family); err != nil {
			return err
		}
	}
	// Install table routes first, endpoint exceptions second, tunnel redirect last.
	for _, f := range []struct {
		flag   string
		enable bool
	}{{"-4", c.RouteIPv4}, {"-6", c.RouteIPv6}} {
		if !f.enable {
			continue
		}
		if _, err := o.run(nil, "ip", f.flag, "route", "add", "table", strconv.Itoa(DefaultRouteTable), "default", "dev", c.Tunnel); err != nil {
			return err
		}
	}
	seen := make(map[string]bool)
	for _, e := range c.Endpoints {
		k := e.IP
		if seen[k] {
			continue
		}
		seen[k] = true
		if _, err := o.run(nil, "ip", familyFlag(e.IP), "rule", "add", "pref", strconv.Itoa(DefaultTransportPriority), "to", hostPrefix(e.IP), "lookup", "main"); err != nil {
			return err
		}
		if familyFlag(e.IP) == "-6" {
			if _, err := o.run(nil, "ip", "-6", "rule", "add", "pref", strconv.Itoa(DefaultUnreachablePriority), "to", hostPrefix(e.IP), "unreachable"); err != nil {
				return err
			}
		}
	}
	for _, f := range []struct {
		flag   string
		enable bool
	}{{"-4", c.RouteIPv4}, {"-6", c.RouteIPv6}} {
		if !f.enable {
			continue
		}
		if _, err := o.run(nil, "ip", f.flag, "rule", "add", "pref", strconv.Itoa(DefaultTunnelPriority), "lookup", strconv.Itoa(DefaultRouteTable)); err != nil {
			return err
		}
	}
	return nil
}
func (o Operations) DNS(c Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	if len(c.DNS) == 0 {
		return nil
	}
	exists, err := o.guardExists()
	if err != nil {
		return err
	}
	if !exists {
		return errors.New("DNS cannot be changed without firewall guard")
	}
	if err := o.VerifyGuardPolicy(c); err != nil {
		return fmt.Errorf("DNS update refused: %w", err)
	}
	if c.DNSMode == "static" {
		return nil // administrator owns resolv.conf; coordinator checks it before use
	}
	args := append([]string{"dns", c.Tunnel}, c.DNS...)
	if _, err = o.run(nil, "resolvectl", args...); err != nil {
		return err
	}
	if _, err = o.run(nil, "resolvectl", "domain", c.Tunnel, "~."); err != nil {
		return err
	}
	if _, err = o.run(nil, "resolvectl", "default-route", c.Tunnel, "yes"); err != nil {
		return err
	}
	return o.VerifyResolvedLink(c)
}

// VerifyResolvedLink is a read-only check of the configured resolved link.
// This does not attest host resolver selection or packet-level leak protection.
// Static DNS remains administrator-owned and is checked by the coordinator.
func (o Operations) VerifyResolvedLink(c Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	if len(c.DNS) == 0 || c.DNSMode == "static" {
		return nil
	}
	return o.verifyResolvedValues(c, []resolvedLinkCheck{
		{"dns", c.DNS}, {"domain", []string{"~."}}, {"default-route", []string{"yes"}},
	})
}

// VerifyResolvedLinkCleared checks that no DNS servers or routing domains
// remain on the managed link. It does not assert global resolver restoration.
func (o Operations) VerifyResolvedLinkCleared(c Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	if len(c.DNS) == 0 || c.DNSMode == "static" {
		return nil
	}
	return o.verifyResolvedValues(c, []resolvedLinkCheck{{"dns", nil}, {"domain", nil}})
}

type resolvedLinkCheck struct {
	verb   string
	values []string
}

func (o Operations) verifyResolvedValues(c Config, checks []resolvedLinkCheck) error {
	// Match only a single link record for the configured interface. Do not
	// accept global settings, another interface, extra values or partial output.
	pattern := regexp.MustCompile(`^Link ([1-9][0-9]*) \(` + regexp.QuoteMeta(c.Tunnel) + `\):[ \t]*(.*)$`)
	var linkID string
	for _, check := range checks {
		out, err := o.run(nil, "resolvectl", check.verb, c.Tunnel)
		if err != nil {
			return fmt.Errorf("VPN DNS %s readback failed: %w", check.verb, err)
		}
		if len(out) > 65536 {
			return fmt.Errorf("VPN DNS %s readback exceeds limit", check.verb)
		}
		match := pattern.FindStringSubmatch(strings.TrimSpace(out))
		if len(match) != 3 || strings.ContainsAny(match[2], "\r\n") {
			return fmt.Errorf("VPN DNS %s readback is not an exact link record", check.verb)
		}
		if linkID != "" && match[1] != linkID {
			return fmt.Errorf("VPN DNS %s readback link identity changed", check.verb)
		}
		linkID = match[1]
		got := strings.Fields(match[2])
		if len(got) != len(check.values) {
			return fmt.Errorf("VPN DNS %s readback mismatch", check.verb)
		}
		for i, want := range check.values {
			if got[i] != want {
				return fmt.Errorf("VPN DNS %s readback mismatch", check.verb)
			}
		}
	}
	return nil
}

// ClearRoutes only deletes rules with reserved pref and known exact shape.
// nft is removed *last* by the CLI after routing and DNS cleanup succeed.
// routeCleanupPlan validates all reserved routing state before performing ANY
// mutation. A foreign rule in a later family must not leave us with a half-
// removed routing policy and a misleadingly successful partial teardown.
// The nftables guard remains installed throughout this operation.
func (o Operations) routeCleanupPlan(c Config) ([][]string, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	var commands [][]string
	for _, f := range []struct {
		flag   string
		enable bool
	}{{"-4", c.RouteIPv4}, {"-6", c.RouteIPv6}} {
		if !f.enable {
			continue
		}
		text, err := o.run(nil, "ip", f.flag, "rule", "show")
		if err != nil {
			return nil, err
		}
		tunnelRules := 0
		for _, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, strconv.Itoa(DefaultTunnelPriority)+":") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) != 5 || fields[0] != strconv.Itoa(DefaultTunnelPriority)+":" || fields[1] != "from" || fields[2] != "all" || fields[3] != "lookup" || fields[4] != strconv.Itoa(DefaultRouteTable) {
				return nil, fmt.Errorf("unrecognized tunnel priority rule, refusing cleanup: %s", line)
			}
			tunnelRules++
			if tunnelRules > 1 {
				return nil, fmt.Errorf("duplicate tunnel priority rule on %s; refusing cleanup", f.flag)
			}
			commands = append(commands, []string{f.flag, "rule", "del", "pref", strconv.Itoa(DefaultTunnelPriority)})
		}
	}
	for _, family := range c.ruleFamilies() {
		expected := make(map[string]string)
		for _, endpoint := range c.Endpoints {
			if familyFlag(endpoint.IP) == family {
				expected[endpoint.IP] = hostPrefix(endpoint.IP)
			}
		}
		text, err := o.run(nil, "ip", family, "rule", "show")
		if err != nil {
			return nil, err
		}
		seen := make(map[string]bool)
		for _, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, strconv.Itoa(DefaultTransportPriority)+":") {
				continue
			}
			destination, ok := transportRuleDestination(line)
			if !ok {
				return nil, fmt.Errorf("unexpected transport bypass rule, refusing cleanup: %s", line)
			}
			ip, parseErr := netip.ParsePrefix(destination)
			var canonical string
			if parseErr == nil {
				if ip.Bits() != ip.Addr().BitLen() {
					return nil, fmt.Errorf("unexpected transport bypass mask: %s", line)
				}
				canonical = ip.Addr().String()
			} else {
				addr, e := netip.ParseAddr(destination)
				if e != nil {
					return nil, fmt.Errorf("unexpected transport bypass destination: %s", line)
				}
				canonical = addr.String()
			}
			if _, ok := expected[canonical]; !ok || seen[canonical] {
				return nil, fmt.Errorf("unrecognized or duplicated transport bypass rule: %s", line)
			}
			seen[canonical] = true
			commands = append(commands, []string{family, "rule", "del", "pref", strconv.Itoa(DefaultTransportPriority), "to", expected[canonical], "lookup", "main"})
		}
		stopped := make(map[string]bool)
		for _, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, strconv.Itoa(DefaultUnreachablePriority)+":") {
				continue
			}
			f := strings.Fields(line)
			if len(f) != 6 || f[1] != "from" || f[2] != "all" || f[3] != "to" || f[5] != "unreachable" {
				return nil, fmt.Errorf("unexpected unreachable rule, refusing cleanup: %s", line)
			}
			ip := strings.TrimSuffix(f[4], "/128")
			if expected[ip] == "" || stopped[ip] {
				return nil, fmt.Errorf("unrecognized or duplicated unreachable rule: %s", line)
			}
			stopped[ip] = true
			commands = append(commands, []string{family, "rule", "del", "pref", strconv.Itoa(DefaultUnreachablePriority), "to", expected[ip], "unreachable"})
		}
	}
	for _, f := range []struct {
		flag   string
		enable bool
	}{{"-4", c.RouteIPv4}, {"-6", c.RouteIPv6}} {
		if !f.enable {
			continue
		}
		text, err := o.routeTableContents(f.flag)
		if err != nil {
			return nil, err
		}
		text = strings.TrimSpace(text)
		if text == "" {
			continue
		}
		lines := strings.Split(text, "\n")
		if len(lines) != 1 || !strings.HasPrefix(strings.TrimSpace(lines[0]), "default dev "+c.Tunnel+" ") && strings.TrimSpace(lines[0]) != "default dev "+c.Tunnel {
			return nil, errors.New("routing table changed, refusing unsafe removal")
		}
		commands = append(commands, []string{f.flag, "route", "del", "table", strconv.Itoa(DefaultRouteTable), "default", "dev", c.Tunnel})
	}
	return commands, nil
}

func (o Operations) ClearRoutes(c Config) error {
	commands, err := o.routeCleanupPlan(c)
	if err != nil {
		return err
	}
	for _, args := range commands {
		if _, err := o.run(nil, "ip", args...); err != nil {
			return err
		}
	}
	return nil
}
func (o Operations) RevertDNS(c Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	if len(c.DNS) == 0 || c.DNSMode == "static" {
		return nil
	}
	if _, err := o.run(nil, "resolvectl", "revert", c.Tunnel); err != nil {
		return err
	}
	return o.VerifyResolvedLinkCleared(c)
}
func (o Operations) RemoveGuard() error {
	_, err := o.run(nil, "nft", "delete", "table", "inet", Table)
	return err
}

// VerifyInterface checks the actual interface only when routes will be installed.
func VerifyInterface(c Config) error {
	iface, err := net.InterfaceByName(c.Tunnel)
	if err != nil {
		return fmt.Errorf("tunnel interface unavailable: %w", err)
	}
	if iface.Flags&net.FlagUp == 0 {
		return errors.New("tunnel interface is not up")
	}
	for _, e := range c.Endpoints {
		if e.Uplink == "" {
			continue
		}
		uplink, err := net.InterfaceByName(e.Uplink)
		if err != nil {
			return fmt.Errorf("transport uplink %s unavailable: %w", e.Uplink, err)
		}
		if uplink.Flags&net.FlagUp == 0 {
			return fmt.Errorf("transport uplink %s is down", e.Uplink)
		}
	}
	return nil
}
