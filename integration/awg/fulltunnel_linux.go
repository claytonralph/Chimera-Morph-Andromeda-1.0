// SPDX-License-Identifier: Apache-2.0

//go:build linux

package awgadapter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	ng "chimera.dev/netguard"
)

// Full tunnel for the all-in-one application on Linux. Order on connect:
//  1. remove any stale Chimera barrier, routes and DNS left by a crash;
//  2. install the fail-closed nftables barrier (only loopback, the tunnel and
//     the exact outer transport endpoints may leave the host);
//  3. route IPv4, and IPv6 when the profile carries it, through table 11806,
//     with endpoint exceptions to main;
//  4. point DNS at the profile's VPN resolvers (systemd-resolved if running,
//     otherwise /etc/resolv.conf, restored on disconnect).
// Disconnect reverses the order. If the process dies, the barrier stays in
// place (no leak) until the next connect or `chimera recover`.

// Static resolver ownership (no systemd-resolved): the original
// resolv.conf is backed up before Chimera writes its own, and restored on
// disconnect only while the file is still Chimera's. Variables so tests can
// redirect them; production values are fixed.
//
// The backup must survive a reboot: /etc/resolv.conf is persistent, so a
// power loss or crash while connected would otherwise boot the machine with
// VPN-only resolvers and no record of the original. /run is tmpfs on Linux,
// so ownership evidence lives under /var/lib and is synced before
// resolv.conf is replaced.
var (
	resolvConfPath   = "/etc/resolv.conf"
	resolvBackupPath = "/var/lib/chimera/dns/resolv.conf.chimera-backup"
	// Present when resolv.conf did not exist before Chimera wrote it.
	resolvAbsentPath = "/var/lib/chimera/dns/resolv.conf.chimera-absent"
	// Locations used by earlier builds, adopted once if still present.
	legacyResolvBackupPath = "/run/chimera/resolv.conf.chimera-backup"
	legacyResolvAbsentPath = "/run/chimera/resolv.conf.chimera-absent"
)

// adoptLegacyStaticDNSState moves ownership evidence written by an earlier
// build from /run into the persistent location, so an upgrade between a
// crash and the next connect still restores the original resolver. It never
// overwrites existing persistent evidence.
func adoptLegacyStaticDNSState() error {
	for _, p := range [][2]string{{legacyResolvBackupPath, resolvBackupPath}, {legacyResolvAbsentPath, resolvAbsentPath}} {
		legacy, current := p[0], p[1]
		if legacy == current {
			continue
		}
		st, err := os.Lstat(legacy)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if !st.Mode().IsRegular() {
			return fmt.Errorf("legacy resolver evidence %s is not a regular file", legacy)
		}
		if _, err := os.Lstat(current); err == nil {
			return fmt.Errorf("resolver evidence exists in both %s and %s; restore manually", legacy, current)
		} else if !os.IsNotExist(err) {
			return err
		}
		data, err := os.ReadFile(legacy)
		if err != nil {
			return err
		}
		if err := writeDurable(current, data); err != nil {
			return err
		}
		if err := os.Remove(legacy); err != nil {
			return err
		}
	}
	return nil
}

// writeDurable exclusively creates a private file and syncs it and its
// directory, so the evidence is on disk before any dependent change.
func writeDurable(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	if err := errors.Join(werr, f.Sync(), f.Close()); err != nil {
		_ = os.Remove(path)
		return err
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// chimeraResolvHeader marks a resolv.conf written by Chimera. Ownership is
// decided by this marker, so a file rewritten meanwhile by NetworkManager,
// DHCP or resolvconf is never overwritten with a stale backup.
const chimeraResolvHeader = "# Written by Chimera VPN while connected; restored on disconnect.\n"

// glibc (MAXNS) honours only the first three nameserver lines.
const maxStaticResolvers = 3

type fullTunnelOwner struct {
	ops    ng.Operations
	cfg    ng.Config
	static bool
	keep   func() bool // leave the barrier for the next session
	stop   chan struct{}
	done   chan struct{}
}

func ipOutput(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	b, err := ng.ExecRunner{}.Run(ctx, nil, "ip", args...)
	return string(b), err
}

func uplinkFor(ip netip.Addr) (string, error) {
	family := "-4"
	if ip.Is6() {
		family = "-6"
	}
	out, err := ipOutput(family, "-j", "route", "get", ip.String())
	if err != nil {
		return "", err
	}
	var routes []struct {
		Dev string `json:"dev"`
	}
	if err := json.Unmarshal([]byte(out), &routes); err != nil || len(routes) == 0 || routes[0].Dev == "" || routes[0].Dev == "lo" {
		return "", fmt.Errorf("no physical route to transport endpoint %s", ip)
	}
	return routes[0].Dev, nil
}

func resolvedAvailable() bool {
	if _, err := ng.ResolveToolPath("resolvectl"); err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	_, err := ng.ExecRunner{}.Run(ctx, nil, "resolvectl", "status")
	return err == nil
}

// clearStaleFullTunnel removes Chimera-owned state from an earlier run that
// did not disconnect cleanly. It touches only Chimera's reserved priorities,
// table and nftables table.
func clearStaleFullTunnel(logf func(string, string, ...any), keepGuard bool) error {
	if restored, err := restoreStaticDNS(); err != nil {
		return fmt.Errorf("restore stale VPN DNS before new session: %w", err)
	} else if restored && logf != nil {
		logf("WARN", "Restored resolv.conf left by an earlier session")
	}
	for _, fam := range []string{"-4", "-6"} {
		for _, pref := range []int{ng.DefaultTunnelPriority, ng.DefaultUnreachablePriority, ng.DefaultTransportPriority} {
			for i := 0; i < 64; i++ {
				if _, err := ipOutput(fam, "rule", "del", "pref", strconv.Itoa(pref)); err != nil {
					break
				}
			}
		}
		_, _ = ipOutput(fam, "route", "flush", "table", strconv.Itoa(ng.DefaultRouteTable))
	}
	if keepGuard {
		return nil
	}
	ops := ng.Operations{R: ng.ExecRunner{}}
	if present, err := ops.GuardPresent(); err == nil && present {
		if err := ops.RemoveGuard(); err == nil && logf != nil {
			logf("WARN", "Removed a stale Chimera kill switch left by an earlier session")
		}
	}
	return nil
}

// readStaticResolver distinguishes an absent file from an existing but
// unusable link. Ordinary resolv.conf symlinks to regular files remain valid.
func readStaticResolver() ([]byte, error) {
	st, err := os.Stat(resolvConfPath)
	if os.IsNotExist(err) {
		if _, linkErr := os.Lstat(resolvConfPath); linkErr == nil {
			return nil, errors.New("resolver path exists but its target is absent")
		} else if !os.IsNotExist(linkErr) {
			return nil, linkErr
		}
	}
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("resolver target is not a regular file")
	}
	return os.ReadFile(resolvConfPath)
}

// A valid absence marker is an empty regular file, never a link or directory.
func inspectStaticDNSMarker() (bool, error) {
	st, err := os.Lstat(resolvAbsentPath)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !st.Mode().IsRegular() || st.Size() != 0 {
		return false, errors.New("invalid resolver absence marker")
	}
	return true, nil
}

// restoreStaticDNS puts back the resolver configuration saved by
// applyStaticDNS. It reports every failure: a disconnect must not claim
// success while resolv.conf still points at the VPN resolvers.
//
// restored is true when Chimera's file was replaced by the original. When
// resolv.conf no longer carries Chimera's marker, another network manager
// has rewritten it since; that newer file is kept and the backup discarded.
func restoreStaticDNS() (restored bool, err error) {
	if err := adoptLegacyStaticDNSState(); err != nil {
		return false, fmt.Errorf("adopt earlier resolv.conf backup: %w", err)
	}
	absent, err := inspectStaticDNSMarker()
	if err != nil {
		return false, fmt.Errorf("inspect resolv.conf absence marker: %w", err)
	}
	st, err := os.Lstat(resolvBackupPath)
	if os.IsNotExist(err) {
		// A missing backup is clean only if neither the resolver nor the
		// absence marker carries unresolved ownership evidence.
		if absent {
			return false, errors.New("resolv.conf absence marker exists but the backup is missing")
		}
		cur, rerr := readStaticResolver()
		if rerr != nil && !os.IsNotExist(rerr) {
			return false, fmt.Errorf("read resolv.conf: %w", rerr)
		}
		if rerr == nil && strings.HasPrefix(string(cur), chimeraResolvHeader) {
			return false, errors.New("resolv.conf still holds Chimera VPN resolvers but the backup is missing; restore it manually")
		}
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read resolv.conf backup: %w", err)
	}
	if !st.Mode().IsRegular() {
		return false, errors.New("resolv.conf backup is not a regular file")
	}
	data, err := os.ReadFile(resolvBackupPath)
	if err != nil {
		return false, fmt.Errorf("read resolv.conf backup: %w", err)
	}
	if absent && len(data) != 0 {
		return false, errors.New("resolver absence marker contradicts nonempty backup")
	}
	cur, err := readStaticResolver()
	if err != nil && !os.IsNotExist(err) {
		return false, fmt.Errorf("read resolv.conf: %w", err)
	}
	if err == nil && !strings.HasPrefix(string(cur), chimeraResolvHeader) {
		// Rewritten by another owner while connected: keep theirs.
		return false, discardStaticDNSBackup()
	}
	if absent {
		if err := os.Remove(resolvConfPath); err != nil && !os.IsNotExist(err) {
			return false, fmt.Errorf("remove Chimera resolv.conf: %w", err)
		}
	} else if err := writeInPlace(resolvConfPath, data); err != nil {
		return false, fmt.Errorf("restore resolv.conf: %w", err)
	}
	return true, discardStaticDNSBackup()
}

func discardStaticDNSBackup() error {
	var errs []error
	for _, p := range []string{resolvBackupPath, resolvAbsentPath} {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// writeInPlace truncates and rewrites the file instead of renaming over it,
// so bind-mounted resolv.conf files (containers, network namespaces) work.
func writeInPlace(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC|os.O_CREATE, 0o644)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	return errors.Join(werr, f.Close())
}

func applyStaticDNS(servers []string) error {
	if len(servers) > maxStaticResolvers {
		return fmt.Errorf("static resolv.conf honours at most %d nameservers; the profile lists %d (use systemd-resolved or fewer DNS servers)", maxStaticResolvers, len(servers))
	}
	// Follow a symlinked resolv.conf only if it is a regular file target.
	old, err := readStaticResolver()
	absent := os.IsNotExist(err)
	if err != nil && !absent {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(resolvBackupPath), 0o700); err != nil {
		return err
	}
	if _, err := os.Lstat(resolvAbsentPath); err == nil {
		return errors.New("unresolved resolv.conf absence marker")
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect resolv.conf absence marker: %w", err)
	}
	// Never overwrite the original backup if an earlier session has
	// not completed restoration. Both files are synced to disk before
	// resolv.conf changes, so a power loss cannot strand VPN resolvers.
	if err := writeDurable(resolvBackupPath, old); err != nil {
		if os.IsExist(err) {
			return fmt.Errorf("create exclusive resolv.conf backup: %w", err)
		}
		return fmt.Errorf("create resolv.conf backup: %w", err)
	}
	if absent {
		if err := writeDurable(resolvAbsentPath, nil); err != nil {
			return errors.Join(fmt.Errorf("create resolv.conf absence marker: %w", err), discardStaticDNSBackup())
		}
	}
	var b strings.Builder
	b.WriteString(chimeraResolvHeader)
	for _, s := range servers {
		b.WriteString("nameserver " + s + "\n")
	}
	b.WriteString("options edns0 trust-ad\n")
	return writeInPlace(resolvConfPath, []byte(b.String()))
}

func (m *Manager) startFullTunnel(iface string, cfg Config) (func() error, error) {
	if err := clearStaleFullTunnel(m.log, m.keepBlocked.Load()); err != nil {
		return nil, err
	}
	gc := ng.Config{Tunnel: iface, TransportUID: os.Geteuid(), RouteIPv4: true, RouteIPv6: carriesIPv6(cfg)}
	seen := map[string]bool{}
	host6 := hostHasIPv6(iface)
	uplinks := map[netip.Addr]string{}
	var noRoute error
	for _, t := range fullTunnelTargets(cfg) {
		ip, err := resolveTransportIP(t.host)
		if err != nil {
			return nil, err
		}
		if ip.Is6() && !host6 {
			if t.spare {
				continue // this computer has IPv6 turned off
			}
			return nil, fmt.Errorf("the server's address %s needs IPv6, which is turned off on this computer", ip)
		}
		port, err := strconv.Atoi(t.port)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("invalid transport port %q", t.port)
		}
		uplink, looked := uplinks[ip]
		if !looked {
			// A network can lead to only some of the server's addresses: most
			// have no IPv6, some have nothing else. followUplink looks again.
			if uplink, err = uplinkFor(ip); err != nil {
				noRoute, uplink = err, ""
			}
			uplinks[ip] = uplink
		}
		key := fmt.Sprintf("%s/%d/%s/%s", ip, port, t.protocol, uplink)
		if seen[key] {
			continue
		}
		seen[key] = true
		gc.Endpoints = append(gc.Endpoints, ng.Endpoint{IP: ip.String(), Port: uint16(port), Protocol: t.protocol, Uplink: uplink})
	}
	if len(gc.Endpoints) == 0 {
		return nil, errors.New("full tunnel requires at least one outer transport endpoint")
	}
	if !slices.ContainsFunc(gc.Endpoints, func(e ng.Endpoint) bool { return e.Uplink != "" }) {
		return nil, noRoute
	}
	for _, d := range cfg.Interface.DNS {
		if d.Is4() {
			gc.DNS = append(gc.DNS, d.String())
		}
	}
	static := false
	if len(gc.DNS) > 0 {
		gc.FullTunnel = true
		if resolvedAvailable() {
			gc.DNSMode = "resolved"
		} else {
			gc.DNSMode = "static"
			static = true
			if len(gc.DNS) > maxStaticResolvers {
				return nil, fmt.Errorf("VPN DNS: static resolv.conf honours at most %d nameservers; the profile lists %d (use systemd-resolved or fewer DNS servers)", maxStaticResolvers, len(gc.DNS))
			}
		}
	}
	if err := gc.Validate(); err != nil {
		return nil, fmt.Errorf("full tunnel plan: %w", err)
	}
	o := &fullTunnelOwner{ops: ng.Operations{R: ng.ExecRunner{}}, cfg: gc, static: static, keep: m.keepBlocked.Load}
	install := o.ops.InstallGuard
	if m.keepBlocked.Load() {
		// The last session's barrier is still up: replace it, never remove it.
		present, err := o.ops.GuardPresent()
		if err != nil {
			return nil, fmt.Errorf("kill switch: %w", err)
		}
		if present {
			install = o.replaceGuard
		}
	}
	if err := install(gc); err != nil {
		return nil, fmt.Errorf("kill switch: %w", err)
	}
	if err := ng.VerifyInterface(gc); err != nil {
		return nil, errors.Join(err, o.close())
	}
	if err := o.ops.Routes(gc); err != nil {
		return nil, errors.Join(fmt.Errorf("full tunnel routes: %w", err), o.close())
	}
	if len(gc.DNS) > 0 {
		var err error
		if static {
			err = applyStaticDNS(gc.DNS)
		} else {
			err = o.ops.DNS(gc)
		}
		if err != nil {
			return nil, errors.Join(fmt.Errorf("VPN DNS: %w", err), o.close())
		}
	}
	m.log("INFO", "Full tunnel active on %s: kill switch on, IPv4 default via VPN, %s, %d transport exception(s), DNS %s",
		iface, ipv6Note(cfg), len(gc.Endpoints), dnsSummary(gc))
	o.stop, o.done = make(chan struct{}), make(chan struct{})
	go o.followUplink(m, cfg)
	return o.close, nil
}

// followUplink is the mobility actuator for full tunnel: when the physical
// route to the server moves to another interface (Wi-Fi to Ethernet or
// mobile), the kill-switch exceptions are replaced in one atomic nftables
// transaction and the VPN sockets are rebound on the new network.
func (o *fullTunnelOwner) followUplink(m *Manager, vpn Config) {
	defer close(o.done)
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	broken := false
	for {
		select {
		case <-o.stop:
			return
		case <-t.C:
		}
		next := o.cfg
		next.Endpoints = append([]ng.Endpoint(nil), o.cfg.Endpoints...)
		changed, moved := false, false
		leads := map[string]string{} // each look starts a program, and an address has many ports
		for i, e := range next.Endpoints {
			ip, err := netip.ParseAddr(e.IP)
			if err != nil {
				continue
			}
			up, looked := leads[e.IP]
			if !looked {
				up, _ = uplinkFor(ip) // "" while no network leads there
				leads[e.IP] = up
			}
			if up == "" || up == e.Uplink || up == o.cfg.Tunnel || up == "lo" {
				continue
			}
			next.Endpoints[i].Uplink = up
			changed = true
			moved = moved || e.Uplink != ""
		}
		if !changed {
			continue
		}
		if err := o.replaceGuard(next); err != nil {
			if !broken {
				m.log("WARN", "Mobility: network changed but the kill switch could not follow: %v", err)
			}
			broken = true
			continue
		}
		broken = false
		o.cfg = next
		if !moved {
			m.log("INFO", "Another address of the server can be reached now")
			continue
		}
		m.log("INFO", "Mobility: network changed; the kill switch follows it")
		m.rebindAfterRoam(vpn)
	}
}

func (o *fullTunnelOwner) replaceGuard(next ng.Config) error {
	if err := next.Validate(); err != nil {
		return err
	}
	rules, err := next.RenderNft()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	// delete + re-add in one nft transaction: no window without the barrier.
	_, err = ng.ExecRunner{}.Run(ctx, []byte("delete table inet "+ng.Table+"\n"+rules), "nft", "-f", "-")
	if err != nil {
		return err
	}
	return o.ops.VerifyGuardPolicy(next)
}

func dnsSummary(gc ng.Config) string {
	if len(gc.DNS) == 0 {
		return "unchanged (profile has no DNS)"
	}
	return strings.Join(gc.DNS, ",") + " via " + gc.DNSMode
}

// close removes DNS, then routes, then the barrier. The barrier is removed
// only after routing has been restored; any failure keeps it installed.
func (o *fullTunnelOwner) close() error {
	if o.stop != nil {
		close(o.stop)
		<-o.done
		o.stop = nil
	}
	var errs []error
	if len(o.cfg.DNS) > 0 {
		if o.static {
			if _, err := restoreStaticDNS(); err != nil {
				errs = append(errs, fmt.Errorf("restore VPN DNS: %w", err))
			}
		} else if err := o.ops.RevertDNS(o.cfg); err != nil {
			errs = append(errs, fmt.Errorf("revert VPN DNS: %w", err))
		}
	}
	if err := o.ops.ClearRoutes(o.cfg); err != nil {
		errs = append(errs, fmt.Errorf("remove full-tunnel routes: %w", err))
	}
	if len(errs) == 0 && o.keep != nil && o.keep() {
		return nil
	}
	if len(errs) == 0 {
		if err := o.ops.RemoveGuard(); err != nil {
			errs = append(errs, fmt.Errorf("remove kill switch: %w", err))
		}
	} else {
		errs = append(errs, errors.New("kill switch left in place; reconnect, or run chimera recover while disconnected"))
	}
	return errors.Join(errs...)
}

// RecoverStaleResolver puts back the original resolv.conf if an earlier
// full-tunnel session was interrupted (crash, kill or reboot) before it
// could restore it. It runs at desktop startup so DNS works again without
// reconnecting. It touches only a resolv.conf that still carries Chimera's
// marker and deliberately leaves any kill switch in place: removing it is
// the next session's decision, not startup's.
func RecoverStaleResolver(logf func(string, string, ...any)) error {
	restored, err := restoreStaticDNS()
	if err != nil {
		return err
	}
	if restored && logf != nil {
		logf("WARN", "Restored resolv.conf left by an interrupted earlier session")
	}
	return nil
}

// rebindAfterRoam re-opens the VPN sockets after the physical network
// changed, so the next packets leave through the new interface.
func (m *Manager) rebindAfterRoam(cfg Config) {
	m.mu.Lock()
	dev := m.dev
	m.mu.Unlock()
	if dev == nil {
		return
	}
	if err := reopenSockets(dev, 5, 200*time.Millisecond); err != nil {
		m.log("WARN", "Mobility: socket rebind after network change failed: %v", err)
	}
	if c := cfg.Interface.Carrier.Mode; c != "" && c != "direct" {
		return // managed carriers re-establish through their own supervisor
	}
	// Re-set direct endpoints so the cached source address of the old
	// network is dropped and the next packet is routed afresh.
	for _, p := range cfg.Peers {
		if p.Endpoint == "" {
			continue
		}
		if err := dev.IpcSet("public_key=" + p.PublicKey + "\nupdate_only=true\nendpoint=" + p.Endpoint + "\n"); err != nil {
			m.log("WARN", "Mobility: endpoint refresh failed: %v", err)
		}
	}
}
