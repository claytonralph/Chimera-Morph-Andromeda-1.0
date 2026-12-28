// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"chimera.dev/platform"
)

// Full tunnel for the application on macOS. Order on connect:
//  1. remove what an earlier session left after a crash;
//  2. put the kill switch into the packet filter;
//  3. fix the way to the server addresses on the physical network, then lead
//     everything else into the tunnel;
//  4. answer all names through the VPN's DNS servers.
// Disconnect reverses the order. If the process dies, the kill switch stays
// (no leak) until the next connect or `chimera recover`; a restart of the
// computer also removes it.

// macAnchor is where the kill switch lives in the packet filter. macOS's own
// rules already evaluate everything under "com.apple/", in the order of the
// names, so nothing of the system's own rules has to be changed.
const macAnchor = "com.apple/000.chimera"

const (
	macPfctl    = "/sbin/pfctl"
	macRouteCmd = "/sbin/route"
	macScutil   = "/usr/sbin/scutil"
)

var macStateDir = "/var/db/chimera"

// macLeft is written before the system is changed, so that a later start can
// undo what a crash left.
type macLeft struct {
	Pins   map[netip.Addr]platform.MacVia `json:"pins,omitempty"`
	Tokens []string                       `json:"tokens,omitempty"`
}

func macLeftPath() string { return filepath.Join(macStateDir, "session.json") }

func readMacLeft() macLeft {
	var l macLeft
	if raw, err := os.ReadFile(macLeftPath()); err == nil {
		_ = json.Unmarshal(raw, &l)
	}
	return l
}

func (l macLeft) save() error {
	if len(l.Pins) == 0 && len(l.Tokens) == 0 {
		if err := os.Remove(macLeftPath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	raw, err := json.Marshal(l)
	if err != nil {
		return err
	}
	tmp := macLeftPath() + ".new"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, macLeftPath())
}

// macLock is held while a full-tunnel session stands. macOS names tunnels
// itself, so their names do not tell which one is Chimera's.
func macLock() (*os.File, error) {
	if err := os.MkdirAll(macStateDir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(macStateDir, "session.lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errors.New("a Chimera tunnel is still up; press OFF or close Chimera first")
		}
		return nil, err
	}
	return f, nil
}

func pfctl(stdin string, args ...string) (string, error) {
	return platform.RunMacTool(stdin, macPfctl, args...)
}

func scutil(commands string) (string, error) {
	return platform.RunMacTool(commands, macScutil)
}

type macTunnel struct {
	m         *Manager
	iface     string
	endpoints []macEndpoint
	dns       []netip.Addr
	ipv6      bool
	rules     string
	left      macLeft
	lock      *os.File
	routed    []netip.Prefix      // half-internet routes that stand
	pinned    map[netip.Addr]bool // had a way of their own at some time
	dnsSet    bool
	stop      chan struct{}
	done      chan struct{}
}

func (m *Manager) startFullTunnel(iface string, cfg Config) (func() error, error) {
	lock, err := macLock()
	if err != nil {
		return nil, err
	}
	t := &macTunnel{m: m, iface: iface, ipv6: carriesIPv6(cfg), lock: lock}
	keep := m.keepBlocked.Load()
	if err := clearMacLeft(m.log, keep); err != nil {
		_ = lock.Close()
		return nil, err
	}
	t.left = readMacLeft() // only the kill switch's own numbers, if it was kept
	fail := func(err error) (func() error, error) { return nil, errors.Join(err, t.close()) }
	if err := t.plan(cfg); err != nil {
		_ = lock.Close()
		return nil, err
	}
	if err := t.block(keep); err != nil {
		return fail(fmt.Errorf("kill switch: %w", err))
	}
	if _, err := t.pin(); err != nil && len(t.left.Pins) == 0 {
		return fail(fmt.Errorf("way to the server: %w", err))
	}
	if err := t.route(); err != nil {
		return fail(fmt.Errorf("full tunnel routes: %w", err))
	}
	if err := t.setDNS(); err != nil {
		return fail(fmt.Errorf("VPN DNS: %w", err))
	}
	dns := "unchanged (profile has no DNS)"
	if len(t.dns) != 0 {
		dns = fmt.Sprint(t.dns)
	}
	m.log("INFO", "Full tunnel active on %s: kill switch on, IPv4 default via VPN, %s, %d transport exception(s), DNS %s", iface, ipv6Note(cfg), len(t.endpoints), dns)
	t.stop, t.done = make(chan struct{}), make(chan struct{})
	go t.follow(cfg)
	return t.close, nil
}

func (t *macTunnel) plan(cfg Config) error {
	seen := map[macEndpoint]bool{}
	for _, target := range fullTunnelTargets(cfg) {
		ip, err := resolveTransportIP(target.host)
		if err != nil {
			return err
		}
		port, err := strconv.ParseUint(target.port, 10, 16)
		if err != nil || port == 0 {
			return fmt.Errorf("invalid transport port %q", target.port)
		}
		e := macEndpoint{ip.WithZone(""), uint16(port), target.protocol}
		if !seen[e] {
			seen[e] = true
			t.endpoints = append(t.endpoints, e)
		}
	}
	if len(t.endpoints) == 0 {
		return errors.New("full tunnel requires at least one outer transport endpoint")
	}
	for _, d := range cfg.Interface.DNS {
		if d.Is4() {
			t.dns = append(t.dns, d)
		}
	}
	t.rules = macRules(t.iface, t.endpoints, t.ipv6)
	n, err := readMacNetwork()
	if err != nil {
		return err
	}
	local := macLocalNetworks(t.iface)
	if len(macPins(t.endpoints, n, local)) == 0 {
		for _, e := range t.endpoints {
			for _, p := range local {
				if p.Contains(e.addr) {
					return nil
				}
			}
		}
		return fmt.Errorf("no physical route to transport endpoint %s", t.endpoints[0].addr)
	}
	return nil
}

// block puts the kill switch in place and checks that it stands. With
// keep, an earlier session's is still there and is replaced in one step.
func (t *macTunnel) block(keep bool) error {
	main, err := pfctl("", "-sr")
	if err != nil {
		return err
	}
	if macMainRules(main) != nil {
		// Nothing is loaded until something first uses the packet filter.
		if _, err := pfctl("", "-f", "/etc/pf.conf"); err != nil {
			return err
		}
		if main, err = pfctl("", "-sr"); err != nil {
			return err
		}
		if err := macMainRules(main); err != nil {
			return err
		}
	}
	if _, err := pfctl(t.rules, "-a", macAnchor, "-f", "-"); err != nil {
		return err
	}
	if !keep || len(t.left.Tokens) == 0 {
		out, err := pfctl("", "-E")
		if err != nil {
			return err
		}
		if token := macToken(out); token != "" {
			t.left.Tokens = append(t.left.Tokens, token)
			if err := t.left.save(); err != nil {
				return err
			}
		}
		// Connections that the filter knows already would pass unasked.
		if _, err := pfctl("", "-F", "states"); err != nil {
			return err
		}
	}
	return macBlockStands()
}

func macBlockStands() error {
	info, err := pfctl("", "-si")
	if err != nil {
		return err
	}
	if !strings.Contains(info, "Status: Enabled") {
		return errors.New("the packet filter is off")
	}
	rules, err := pfctl("", "-a", macAnchor, "-sr")
	if err != nil {
		return err
	}
	if !macRulesStand(rules) {
		return errors.New("the rules are missing")
	}
	return nil
}

// pin gives every server address its way outside the tunnel, following the
// network this computer is on now. moved tells that an address which had a way
// before got another one, or got it back. An address without a way is blocked.
func (t *macTunnel) pin() (moved bool, err error) {
	n, err := readMacNetwork()
	if err != nil {
		return false, err
	}
	want := macPins(t.endpoints, n, macLocalNetworks(t.iface))
	drop, add := n.macPinChange(t.left.Pins, want)
	if len(drop) == 0 && len(add) == 0 {
		return false, nil
	}
	old, next := t.left.Pins, map[netip.Addr]platform.MacVia{}
	for a, via := range want {
		next[a] = via
	}
	t.left.Pins = next
	if err := t.left.save(); err != nil {
		t.left.Pins = old
		return false, err
	}
	for _, a := range drop {
		// macOS removes them itself when the network goes.
		_, _ = platform.RunMacTool("", macRouteCmd, platform.MacRouteArgs("delete", netip.PrefixFrom(a, a.BitLen()), old[a])...)
	}
	for _, a := range add {
		to := netip.PrefixFrom(a, a.BitLen())
		if _, e := platform.RunMacTool("", macRouteCmd, platform.MacRouteArgs("add", to, next[a])...); e != nil {
			if _, e2 := platform.RunMacTool("", macRouteCmd, platform.MacRouteArgs("change", to, next[a])...); e2 != nil {
				err = errors.Join(err, e)
				delete(next, a) // the next look tries again
				continue
			}
		}
		moved = moved || t.pinned[a]
		if t.pinned == nil {
			t.pinned = map[netip.Addr]bool{}
		}
		t.pinned[a] = true
	}
	return moved, err
}

func (t *macTunnel) route() error {
	for _, p := range macHalves(t.ipv6) {
		if _, err := platform.RunMacTool("", macRouteCmd, platform.MacRouteArgs("add", p, platform.MacVia{Interface: t.iface})...); err != nil {
			return err
		}
		t.routed = append(t.routed, p)
	}
	return nil
}

func (t *macTunnel) setDNS() error {
	if len(t.dns) == 0 {
		return nil
	}
	t.dnsSet = true
	if _, err := scutil(macDNSCommands(t.dns)); err != nil {
		return err
	}
	if !t.dnsStands() {
		return errors.New("the system did not take the VPN's DNS servers")
	}
	forgetMacNames()
	return nil
}

func (t *macTunnel) dnsStands() bool {
	out, err := scutil("show " + macDNSKey + "\nquit\n")
	return err == nil && macDNSStands(out, t.dns)
}

// forgetMacNames drops answers that came from other DNS servers.
func forgetMacNames() {
	_, _ = platform.RunMacTool("", "/usr/bin/dscacheutil", "-flushcache")
	_, _ = platform.RunMacTool("", "/usr/bin/killall", "-HUP", "mDNSResponder")
}

func clearMacDNS() (bool, error) {
	out, err := scutil("show " + macDNSKey + "\nquit\n")
	if err != nil {
		return false, err
	}
	if macKeyMissing(out) {
		return false, nil
	}
	if _, err := scutil("remove " + macDNSKey + "\nquit\n"); err != nil {
		return false, err
	}
	forgetMacNames()
	return true, nil
}

// follow keeps the way to the server right while the computer moves between
// networks, and puts back anything of the tunnel that another program removed.
func (t *macTunnel) follow(cfg Config) {
	defer close(t.done)
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	broken := false
	for n := 1; ; n++ {
		select {
		case <-t.stop:
			return
		case <-tick.C:
		}
		moved, err := t.pin()
		if err != nil && !broken {
			t.m.log("WARN", "Mobility: the way to the server could not follow the network: %v", err)
		}
		broken = err != nil
		if moved {
			t.m.log("INFO", "Mobility: network changed; the way to the server follows it")
			t.m.rebindAfterRoam(cfg)
		}
		t.mendRoutes()
		if n%8 == 0 {
			t.mendRest()
		}
	}
}

func (t *macTunnel) mendRoutes() {
	n, err := readMacNetwork()
	if err != nil {
		return
	}
	for _, p := range n.lostHalves(t.routed, t.iface) {
		if _, err := platform.RunMacTool("", macRouteCmd, platform.MacRouteArgs("add", p, platform.MacVia{Interface: t.iface})...); err == nil {
			t.m.log("WARN", "Put back the tunnel's route %s", p)
		}
	}
}

func (t *macTunnel) mendRest() {
	if err := macBlockStands(); err != nil {
		t.m.log("WARN", "The kill switch was changed by another program (%v); putting it back", err)
		if err := t.block(false); err != nil {
			t.m.log("ERROR", "The kill switch could not be put back: %v", err)
		}
	}
	if t.dnsSet && !t.dnsStands() {
		t.m.log("WARN", "Another program removed the VPN's DNS servers; putting them back")
		if err := t.setDNS(); err != nil {
			t.m.log("ERROR", "The VPN's DNS servers could not be put back: %v", err)
		}
	}
}

// close removes DNS, then routes, then the kill switch. A failure before the
// last step leaves the kill switch in place.
func (t *macTunnel) close() error {
	if t.stop != nil {
		close(t.stop)
		<-t.done
		t.stop = nil
	}
	defer t.lock.Close()
	var errs []error
	if t.dnsSet {
		if _, err := clearMacDNS(); err != nil {
			errs = append(errs, fmt.Errorf("restore DNS: %w", err))
		}
	}
	n, err := readMacNetwork()
	if err != nil {
		errs = append(errs, err)
	}
	lost := n.lostHalves(t.routed, t.iface)
	for _, p := range t.routed {
		if slices.Contains(lost, p) {
			continue
		}
		if _, err := platform.RunMacTool("", macRouteCmd, platform.MacRouteArgs("delete", p, platform.MacVia{Interface: t.iface})...); err != nil {
			errs = append(errs, fmt.Errorf("remove full-tunnel routes: %w", err))
		}
	}
	t.routed = nil
	errs = append(errs, unpinMac(&t.left, n))
	if err := errors.Join(errs...); err != nil {
		return errors.Join(err, errors.New("kill switch left in place; reconnect, or run chimera recover while disconnected"))
	}
	if t.m.keepBlocked.Load() {
		return nil
	}
	return unblockMac(&t.left)
}

// unpinMac removes the server routes that still are the ones Chimera set.
func unpinMac(l *macLeft, n macNetwork) error {
	var errs []error
	for a, via := range l.Pins {
		if n.hosts[a] != via {
			continue
		}
		if _, err := platform.RunMacTool("", macRouteCmd, platform.MacRouteArgs("delete", netip.PrefixFrom(a, a.BitLen()), via)...); err != nil {
			errs = append(errs, fmt.Errorf("remove the route to the server: %w", err))
		}
	}
	if len(errs) == 0 {
		l.Pins = nil
		errs = append(errs, l.save())
	}
	return errors.Join(errs...)
}

func unblockMac(l *macLeft) error {
	if _, err := pfctl("", "-a", macAnchor, "-F", "rules"); err != nil {
		return fmt.Errorf("remove kill switch: %w", err)
	}
	for _, token := range l.Tokens {
		_, _ = pfctl("", "-X", token) // unknown after a restart of the computer
	}
	l.Tokens = nil
	return l.save()
}

// clearMacLeft undoes what an earlier session left. The caller holds the lock.
func clearMacLeft(logf func(string, string, ...any), keepBlock bool) error {
	if restored, err := clearMacDNS(); err != nil {
		return fmt.Errorf("restore DNS: %w", err)
	} else if restored {
		logf("INFO", "Restored the DNS settings an earlier session had changed")
	}
	l := readMacLeft()
	n, err := readMacNetwork()
	if err != nil {
		return err
	}
	had := len(l.Pins)
	if err := unpinMac(&l, n); err != nil {
		return err
	}
	if had != 0 {
		logf("INFO", "Removed the server route(s) of an earlier session")
	}
	if keepBlock {
		return nil
	}
	left, err := BlockLeftBehind()
	if err != nil {
		return err
	}
	if !left && len(l.Tokens) == 0 {
		return nil
	}
	if err := unblockMac(&l); err != nil {
		return err
	}
	if left {
		logf("INFO", "Removed the kill switch an earlier session had left")
	}
	return nil
}

// BlockLeftBehind reports whether an earlier session's kill switch is still
// blocking the internet. Ask only while this process has no session.
func BlockLeftBehind() (bool, error) {
	out, err := pfctl("", "-a", macAnchor, "-sr")
	if err != nil {
		return false, fmt.Errorf("read kill switch state: %w", err)
	}
	return macRulesStand(out), nil
}

// RecoverHost undoes what an interrupted full-tunnel session left on this
// computer: DNS, the server routes, and last the kill switch.
func RecoverHost(logf func(string, string, ...any)) error {
	lock, err := macLock()
	if err != nil {
		return err
	}
	defer lock.Close()
	return clearMacLeft(logf, false)
}

// RecoverStaleResolver gives the system its own DNS servers back when an
// earlier session was interrupted. The kill switch stays.
func RecoverStaleResolver(logf func(string, string, ...any)) error {
	lock, err := macLock()
	if err != nil {
		return nil // a session stands; its DNS is not stale
	}
	defer lock.Close()
	restored, err := clearMacDNS()
	if restored && logf != nil {
		logf("WARN", "Restored the DNS settings an earlier session had changed")
	}
	return err
}

// OtherSession is an error while any Chimera on this computer has a tunnel.
func OtherSession() error {
	lock, err := macLock()
	if err != nil {
		return err
	}
	return lock.Close()
}

func canKeepBlocked() bool { return true }

func warmNativeShell() {}

// macOS always runs IPv6 on its tunnels.
func hostHasIPv6(string) bool { return true }

func networkPresent() bool {
	n, err := readMacNetwork()
	return err != nil || n.v4.IsValid() || n.v6.IsValid()
}

func macLocalNetworks(tunnel string) []netip.Prefix {
	var out []netip.Prefix
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for _, i := range ifaces {
		if i.Name == tunnel || i.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				out = append(out, p)
			}
		}
	}
	return out
}
