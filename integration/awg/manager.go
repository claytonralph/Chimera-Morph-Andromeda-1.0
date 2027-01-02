// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"bufio"
	"chimera.dev/awgadapter/configcompat/profile"
	"chimera.dev/coreruntime"
	"chimera.dev/dataplaneengine"
	"chimera.dev/pq"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"chimera.dev/awgadapter/configcompat/uapiwire"
	c "chimera.dev/contracts"
	"chimera.dev/mobilityengine"
	"chimera.dev/platform"
	"chimera.dev/winsecret"
	awgconn "github.com/amnezia-vpn/amneziawg-go/v3/conn"
	awgdevice "github.com/amnezia-vpn/amneziawg-go/v3/device"
	awgtun "github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

type LogFunc func(level, message string)

// Status is the neutral application readback; retain the historical adapter name.
type Status = c.Status

type Manager struct {
	noObservationDefaults bool // host selects ordinary profile defaults only; not admission authority
	mu                    sync.Mutex
	endpointMu            sync.Mutex
	carrierEndpointOpen   bool
	fullTunnel            bool
	ipv6                  bool          // the full tunnel carries IPv6 too
	vpnDNSConfigured      bool          // set only after the native full-tunnel owner succeeds
	fullTunnelGuardLost   atomic.Bool   // Windows kill switch failed re-verification
	keepBlocked           atomic.Bool   // between two servers: the kill switch outlives the session
	tunLUID               uint64        // native Windows adapter LUID of the current tunnel (0 elsewhere)
	second                *secondServer // two servers in a row: the tunnel inside this one
	pq                    *pqSession    // post-quantum key renewal of the current session
	dev                   *awgdevice.Device
	rxRecovery            *receiveRecovery
	mobility              *mobilityRunner
	autopilot             *autopilotRun     // client: live transport choice
	autopilotServers      []*managedCarrier // server: Autopilot carrier listeners
	autopilotDisguise     bool              // the website disguise is on (client or server)
	autopilotServerFiles  *autopilotFiles
	features              coreruntime.Features // projected at connect, for the module inventory
	mobilityConfigured    bool                 // profile names a mobility mode with spare endpoints
	core                  *coreTun
	iface                 string
	cleanup               func() error
	carrier               *managedCarrier
	lastErr               string
	network               c.NetworkConfigurator
	cleanupErr            error // sticky until operator verifies network state and starts a fresh manager
	startedAt             time.Time
	expectsHandshake      bool
	internet              *internetCheck
	hideMode              dataplaneengine.HideMode // the app's setting
	hidePeer              *awgdevice.Peer          // the server, on a device
	logf                  LogFunc
}

var sensitiveBackendField = regexp.MustCompile(`(?i)(private_key|preshared_key|public_key|header_protection_key|i[1-5])=([^\s]+)`)

func redactBackendLog(message string) string {
	return sensitiveBackendField.ReplaceAllString(message, "$1=[redacted]")
}

func NewManager(logf LogFunc) *Manager { return &Manager{logf: logf, network: platform.Configurator{}} }

// NewManagerWithoutObservationDefaults retains all existing admission checks
// but does not implicitly opt imported profiles into observation features.
func NewManagerWithoutObservationDefaults(logf LogFunc) *Manager {
	m := NewManager(logf)
	m.noObservationDefaults = true
	return m
}

func (m *Manager) validateProfile(text string) (Config, error) {
	return validateApplicationProfileWithDefaults(text, !m.noObservationDefaults)
}

func applyNetworkPlanWith(network c.NetworkConfigurator, plan c.NetworkPlan) (func() error, error) {
	return c.ApplyNetworkPlan(network, plan)
}

func (m *Manager) log(level, format string, args ...any) {
	if m.logf != nil {
		m.logf(level, redactBackendLog(fmt.Sprintf(format, args...)))
	}
}

func (m *Manager) Connect(configText, interfaceName string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cleanupErr != nil {
		return m.cleanupErr
	}
	if m.dev != nil {
		return errors.New("Chimera is already connected")
	}
	if m.network == nil {
		return errors.New("network configurator unavailable")
	}
	m.lastErr = ""
	configText, secondText, err := splitSecondServer(configText)
	if err != nil {
		m.lastErr = err.Error()
		return err
	}
	cfg, err := m.validateProfile(configText)
	if err != nil {
		m.lastErr = err.Error()
		return err
	}
	var secondPlan *secondServerPlan
	if secondText != "" {
		second, err := m.validateProfile(secondText)
		if err == nil {
			secondPlan, err = planSecondServer(cfg, second)
		}
		if err != nil {
			m.lastErr = err.Error()
			return err
		}
		cfg = secondPlan.system(cfg)
	}
	// A Windows default-route client has no protected full-tunnel owner.
	// Refuse before creating a native interface, device or listener.
	if err := validateNativeFullTunnelPlatform(runtime.GOOS, false, cfg); err != nil {
		m.lastErr = err.Error()
		return err
	}
	if err := validateManagerCarrierAdmission(cfg.Interface.Carrier); err != nil {
		m.lastErr = err.Error()
		return err
	}
	if interfaceName == "" {
		interfaceName = defaultTunnelName(runtime.GOOS)
	}
	if !validInterfaceName(interfaceName) {
		m.lastErr = "invalid interface name"
		return fmt.Errorf("invalid interface name %q", interfaceName)
	}
	if _, err := uapiwire.PlanResourcePreflight(cfg.Lines, 0, 0, nil, false); err != nil {
		m.lastErr = redactBackendLog(err.Error())
		return fmt.Errorf("Chimera resource preflight: %s", m.lastErr)
	}
	if cfg.Interface.ListenPort > 0 {
		if err := uapiwire.CheckListenerPortSET(cfg.Lines, 0, nil); err != nil {
			m.lastErr = redactBackendLog(err.Error())
			return fmt.Errorf("Chimera listener preflight: %s", m.lastErr)
		}
	}
	resolve := func(publicKey string) (mobilityengine.PeerView, error) {
		p, ok := cfg.PeerByKey(strings.ToLower(publicKey))
		if !ok {
			p, ok = cfg.PeerByKey(publicKey)
		}
		if !ok {
			return mobilityengine.PeerView{}, fmt.Errorf("unknown peer in mobility request")
		}
		candidates := []string{}
		if p.Endpoint != "" {
			candidates = append(candidates, p.Endpoint)
		}
		return mobilityengine.PeerView{ID: publicKey, Exists: true, Candidates: candidates}, nil
	}
	if err := uapiwire.ValidateEndpointConfig(resolve, cfg.Lines); err != nil {
		m.lastErr = redactBackendLog(err.Error())
		return fmt.Errorf("Chimera mobility validation: %s", m.lastErr)
	}
	mobilityPlan, mobilityKeys, err := mobilityPolicies(cfg)
	if err != nil {
		m.lastErr = err.Error()
		return err
	}

	if _, err := net.InterfaceByName(interfaceName); err == nil {
		return errors.New("tunnel interface already exists; refusing to modify an existing adapter")
	}
	warmNativeShell() // it takes a moment, and so does the adapter
	baseTun, err := m.createTunnel(interfaceName, cfg)
	if err != nil {
		m.lastErr = err.Error()
		var cleanupErr error
		if baseTun != nil {
			cleanupErr = m.recordCleanupFailure(baseTun.Close())
		}
		return errors.Join(fmt.Errorf("create TUN: %w", err), cleanupErr)
	}
	actualName, nameErr := baseTun.Name()
	if nameErr != nil || !validInterfaceName(actualName) {
		return errors.Join(errors.New("backend returned an invalid tunnel interface name"), m.recordCleanupFailure(baseTun.Close()))
	}
	m.tunLUID = nativeTunLUID(baseTun)
	if usesIPv6(cfg) && !hostHasIPv6(actualName) {
		m.log("INFO", "IPv6 is turned off on this computer; the tunnel carries IPv4 only")
		cfg = withoutIPv6(cfg)
	}
	// Bind the default native executor to the newly acquired device before
	// the backend starts. Explicit host executors retain their own ownership.
	network, err := bindOwnedNativeNetwork(m.network, baseTun, actualName)
	if err != nil {
		return errors.Join(err, m.recordCleanupFailure(baseTun.Close()))
	}
	// Post-quantum renewal resumes from the newest key both sides agreed.
	var pqStore *pqStore
	if cfg.Interface.ChimeraPQ || secondPlan != nil {
		pqStore = openPQStore(m.log)
	}
	var second *secondServer
	if secondPlan != nil {
		if second, err = secondPlan.open(baseTun, pqStore, m.log); err != nil {
			m.lastErr = err.Error()
			return err
		}
		baseTun = second.inside
	}
	wrappedTun, err := newCoreTun(baseTun, cfg)
	if err != nil {
		m.lastErr = err.Error()
		return errors.Join(fmt.Errorf("initialize Chimera dataplane: %w", err), m.recordCleanupFailure(baseTun.Close()))
	}

	logger := &awgdevice.Logger{
		Verbosef: func(format string, args ...any) { m.log("DEBUG", format, args...) },
		Errorf: func(format string, args ...any) {
			wrappedTun.observeBackendError(format)
			m.log("ERROR", format, args...)
		},
	}
	bind := awgconn.NewDefaultBind()
	if runtime.GOOS == "windows" && enduranceDirectClient(cfg) {
		// The field failure occurs on the low-rate Windows direct path.
		// Use ordinary UDP sockets instead of Windows registered I/O for this
		// narrowly scoped profile; wire format and keys are unchanged.
		bind = awgconn.NewStdNetBind()
		m.log("INFO", "Endurance direct UDP: standard socket backend")
	}
	if cfg.Interface.Carrier.Mode != "" && cfg.Interface.Carrier.Mode != "direct" {
		bind = newCarrierBind(bind, cfg.Interface.Carrier)
	}
	autopilotClient := cfg.Interface.Autopilot.Enabled && !profileAutopilotServer(cfg)
	var apBind *autopilotBind
	var apNetwork networkWatch
	if autopilotClient {
		apBind = newAutopilotBind(bind)
		if fullTunnelRequested(cfg) {
			apBind.reach = newPathReach(cfg)
		}
		bind = apBind
		// Read the network before routes and the kill switch change the view.
		apNetwork = watchNetwork(cfg.Peers[0].PublicKey)
	}
	dev := awgdevice.NewDevice(wrappedTun, bind, logger)
	if clientPinsEndpoint(cfg) {
		// Under the full tunnel only the configured transport addresses leave
		// outside the tunnel. Following a reply from any other server address
		// (a server with several addresses, or NAT in between) would route
		// the outer packets into the tunnel itself and loop. Pin the endpoint
		// before peers exist; Autopilot and failover still set it explicitly.
		dev.DisableSomeRoamingForBrokenMobileSemantics()
	}
	var recovery *receiveRecovery
	// Receive recovery is active for every profile, carrier and platform: a
	// stopped receiver is rebound in place; keys and configuration are unchanged.
	{
		recovery = newReceiveRecovery(dev, func(format string, args ...any) { m.log("ERROR", format, args...) }, wrappedTun.inboundPackets.Load)
		dev.SetChimeraReceiveStoppedCallback(recovery.OnStopped)
	}
	connectHiding(dev, wrappedTun, hidingServer(cfg))
	dev.SetChimeraPaddingSelector(wrappedTun.selectWirePadding)
	dev.SetChimeraEvidenceCallbacks(wrappedTun.beforeSend, wrappedTun.observePeerReceive)
	if cfg.Interface.ChimeraMobility {
		dev.SetChimeraEndpointObserver(wrappedTun.observeEndpoint)
	}
	if cfg.Interface.ChimeraTransportControl {
		dev.SetChimeraTransportCallbacks(wrappedTun.decideTransportRetry, wrappedTun.observeTransportHandshake)
	}
	if err := dev.IpcSet(cfg.UAPI); err != nil {
		closeErr := closeOwnedDevice(dev, wrappedTun)
		m.lastErr = redactBackendLog(err.Error())
		return errors.Join(fmt.Errorf("AmneziaWG configuration: %s", m.lastErr), m.recordCleanupFailure(closeErr))
	}
	pqPlan, err := newPQPlan(cfg)
	if err != nil {
		closeErr := closeOwnedDevice(dev, wrappedTun)
		m.lastErr = "post-quantum settings: " + err.Error()
		return errors.Join(errors.New(m.lastErr), m.recordCleanupFailure(closeErr))
	}
	var pqRings []pq.Keyring
	if pqPlan != nil {
		if second != nil {
			pqPlan.dial = func(to netip.AddrPort) (net.Conn, error) { return second.inside.dialUDP(to), nil }
		}
		if pqRings, err = pqPlan.restore(dev, pqStore); err != nil {
			closeErr := closeOwnedDevice(dev, wrappedTun)
			return errors.Join(errors.New("restore post-quantum key"), m.recordCleanupFailure(closeErr))
		}
	}
	var carrier *managedCarrier
	if cfg.Interface.Carrier.Mode != "" && cfg.Interface.Carrier.Mode != "direct" && cfg.Interface.Carrier.Role == "client" {
		// The managed carrier may move the peer to another loopback relay
		// port (TCP/TLS generations); it owns that endpoint while it runs.
		peerKey := cfg.Peers[0].PublicKey
		m.endpointMu.Lock()
		m.carrierEndpointOpen = true
		m.endpointMu.Unlock()
		carrier, err = startManagedCarrierWithPolicy(cfg, m.log, true, func(endpoint string) error {
			return m.updateCarrierEndpoint(dev, peerKey, endpoint)
		})
		if err != nil {
			m.endpointMu.Lock()
			m.carrierEndpointOpen = false
			m.endpointMu.Unlock()
			closeErr := closeOwnedDevice(dev, wrappedTun)
			m.lastErr = "managed carrier startup failed"
			return errors.Join(fmt.Errorf("managed carrier startup: %w", err), m.recordCleanupFailure(closeErr))
		}
	}
	if err := dev.Up(); err != nil {
		var closeErr error
		if carrier != nil {
			closeErr = m.stopCarrierInstance(carrier)
		}
		downErr := dev.Down()
		closeErr = errors.Join(closeErr, closeOwnedDevice(dev, wrappedTun))
		m.lastErr = redactBackendLog(err.Error())
		return errors.Join(fmt.Errorf("start encrypted device: %s", m.lastErr), m.recordCleanupFailure(errors.Join(closeErr, downErr)))
	}
	var cleanup func() error
	{
		cleanup, err = applyNetworkPlanWith(network, nativeNetworkPlan(actualName, cfg))
		if err == nil && fullTunnelRequested(cfg) && cfg.Interface.Carrier.Role != "server" {
			netCleanup := cleanup
			ftCleanup, ftErr := m.startFullTunnel(actualName, cfg)
			if ftErr != nil {
				err = networkSetupFailure(fmt.Errorf("full tunnel: %w", ftErr), netCleanup())
			} else {
				m.fullTunnel = true
				m.ipv6 = carriesIPv6(cfg)
				m.vpnDNSConfigured = len(cfg.Interface.DNS) != 0
				cleanup = func() error { return errors.Join(ftCleanup(), netCleanup()) }
			}
		}
		if err == nil && second != nil {
			if err = second.start(pqStore, m.log); err != nil {
				second.stopRenewal()
				err = networkSetupFailure(err, cleanup())
				m.fullTunnel, m.ipv6, m.vpnDNSConfigured = false, false, false
			}
		}
	}
	if err != nil {
		var closeErr error
		if carrier != nil {
			closeErr = carrier.close()
		}
		downErr := dev.Down()
		closeErr = errors.Join(closeErr, closeOwnedDevice(dev, wrappedTun))
		m.lastErr = err.Error()
		setupErr := m.recordNetworkSetupFailure(fmt.Errorf("configure tunnel network: %w", err))
		return errors.Join(setupErr, m.recordCleanupFailure(errors.Join(closeErr, downErr)))
	}

	if cfg.Interface.Carrier.Mode != "" && cfg.Interface.Carrier.Mode != "direct" && cfg.Interface.Carrier.Role == "server" {
		carrier, err = startManagedCarrierWithLog(cfg, m.log)
		if err != nil {
			m.endpointMu.Lock()
			m.carrierEndpointOpen = false
			m.endpointMu.Unlock()
			downErr := dev.Down()
			rollbackErr := cleanup()
			closeErr := closeOwnedDevice(dev, wrappedTun)
			m.lastErr = "managed carrier startup failed"
			return errors.Join(fmt.Errorf("managed carrier startup: %w", err), m.recordCleanupFailure(errors.Join(downErr, rollbackErr, closeErr)))
		}
	}
	m.second = second
	m.dev, m.core, m.iface, m.cleanup, m.carrier = dev, wrappedTun, actualName, cleanup, carrier
	m.features = coreruntime.FromProfile(cfg.Interface.InterfaceConfig)
	m.mobilityConfigured = cfg.Interface.MobilityActive()
	if autopilotClient {
		run, apErr := m.startAutopilotClient(dev, apBind, cfg, mobilityPlan, mobilityKeys, apNetwork)
		if apErr != nil {
			// The direct path keeps working without Autopilot.
			m.log("ERROR", "Chimera Autopilot could not start; staying on direct UDP: %v", apErr)
			apBind.setDirect()
		} else {
			m.autopilot = run
			m.autopilotDisguise = cfg.Interface.Autopilot.Site != ""
		}
	}
	if cfg.Interface.Autopilot.Enabled && profileAutopilotServer(cfg) {
		if err := m.startAutopilotServer(cfg); err != nil {
			m.log("ERROR", "Chimera Autopilot carriers could not start; direct UDP only: %v", err)
		} else if cfg.Interface.Autopilot.Site != "" {
			m.autopilotDisguise = true
			m.log("INFO", "Website disguise on: the Autopilot ports serve a website to anyone but enrolled devices")
		}
	}
	if m.autopilot != nil {
		// Autopilot owns mobility: it runs only while the direct rung is active.
	} else if runner, err := startMobility(dev, dev.Wait(), mobilityPlan, mobilityKeys, m.log); err != nil {
		// Policies were validated before the device existed; never leave the
		// session half-wired if construction still fails.
		m.log("ERROR", "Chimera mobility could not start: %v", err)
	} else {
		m.mobility = runner
	}
	m.rxRecovery = recovery
	if pqPlan != nil {
		if session, err := pqPlan.start(dev, pqStore, pqRings, m.log); err != nil {
			m.log("ERROR", "Post-quantum key renewal could not start: %v", err)
		} else {
			m.pq = session
			m.log("INFO", "Post-quantum key renewal on: ML-KEM-768 + X25519 inside the tunnel")
		}
	}
	if m.fullTunnel {
		if probes, ok := newInternetProbes(cfg, func() (uint64, uint64) {
			return wrappedTun.inboundPackets.Load(), wrappedTun.outboundPackets.Load()
		}); ok {
			m.internet = startInternetCheck(probes, m.log)
		}
	}
	if !hidingServer(cfg) && len(cfg.Peers) == 1 {
		m.hidePeer = devicePeer(dev, cfg.Peers[0].PublicKey)
		m.applyHiding()
	}
	m.lastErr = ""
	m.startedAt = time.Now()
	m.expectsHandshake = false
	for _, peer := range cfg.Peers {
		if peer.Endpoint != "" {
			m.expectsHandshake = true
		}
	}
	m.log("INFO", "Chimera Core policy validation passed; AmneziaWG userspace device started on %s", actualName)
	m.log("INFO", "Configured %d peer(s), %d tunnel address(es)", len(cfg.Peers), len(cfg.Interface.Addresses))
	m.log("INFO", "Morph authenticated padding enabled=%t max_extra=%d; timing enabled=%t", cfg.Interface.ChimeraMorph, cfg.Interface.ChimeraMaxPadding, cfg.Interface.ChimeraTiming)
	m.log("INFO", "Full tunnel: %t; automatic AllowedIPs routes: %t", m.fullTunnel, cfg.Interface.AutoRoutes)
	return nil
}

func (m *Manager) ConnectFile(path, interfaceName string) error {
	data, err := ReadSecureConfig(path)
	if err != nil {
		return err
	}
	return m.Connect(string(data), interfaceName)
}

func (m *Manager) updateCarrierEndpoint(dev *awgdevice.Device, publicKey, endpoint string) error {
	m.endpointMu.Lock()
	defer m.endpointMu.Unlock()
	if !m.carrierEndpointOpen {
		return errors.New("carrier endpoint owner is closed")
	}
	if endpoint == "" || publicKey == "" {
		return errors.New("invalid carrier endpoint update")
	}
	return dev.IpcSet(fmt.Sprintf("public_key=%s\nendpoint=%s\n", publicKey, endpoint))
}

func (m *Manager) stopCarrierInstance(carrier *managedCarrier) error {
	m.endpointMu.Lock()
	m.carrierEndpointOpen = false
	m.endpointMu.Unlock()
	if carrier == nil {
		return nil
	}
	return carrier.close()
}

func (m *Manager) Disconnect() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.internet.stop()
	m.internet = nil
	m.hidePeer = nil
	m.pq.stop()
	m.pq = nil
	m.second.stopRenewal()
	m.mobility.stop()
	m.mobility = nil
	apErr := m.autopilot.stop()
	m.autopilot = nil
	for _, sc := range m.autopilotServers {
		apErr = errors.Join(apErr, sc.close())
	}
	m.autopilotServers = nil
	m.autopilotDisguise = false
	m.autopilotServerFiles.remove()
	m.autopilotServerFiles = nil
	if apErr != nil {
		m.log("WARN", "Chimera Autopilot stop: %v", apErr)
	}
	if m.dev == nil {
		return m.cleanupErr
	}
	var errs []error
	if m.carrier != nil {
		if err := m.stopCarrierInstance(m.carrier); err != nil {
			errs = append(errs, fmt.Errorf("stop managed carrier: %w", err))
		}
		m.carrier = nil
	} else {
		m.endpointMu.Lock()
		m.carrierEndpointOpen = false
		m.endpointMu.Unlock()
	}
	if err := m.dev.Down(); err != nil {
		errs = append(errs, fmt.Errorf("stop encrypted device: %w", err))
	}
	if m.cleanup != nil {
		if err := m.cleanup(); err != nil {
			errs = append(errs, fmt.Errorf("remove tunnel routes: %w", err))
		}
	}
	if err := closeOwnedDevice(m.dev, m.core); err != nil {
		errs = append(errs, err)
	}
	m.dev, m.core, m.cleanup = nil, nil, nil
	m.second = nil
	m.fullTunnel, m.ipv6 = false, false
	m.vpnDNSConfigured = false
	m.rxRecovery = nil
	m.startedAt = time.Time{}
	m.expectsHandshake = false
	if err := m.recordCleanupFailure(errors.Join(errs...)); err != nil {
		return err
	}
	m.lastErr = ""
	m.log("INFO", "Chimera tunnel disconnected")
	return nil
}

// recordCleanupFailure is called under the manager lock. A retry must not
// silently clear evidence of incomplete rollback.
func (m *Manager) recordCleanupFailure(err error) error {
	if err != nil && m.cleanupErr == nil {
		m.cleanupErr = fmt.Errorf("tunnel teardown unverified; verify network state before restarting Chimera: %w", err)
		m.lastErr = m.cleanupErr.Error()
	}
	return m.cleanupErr
}

// Keep ordinary configuration failures retryable, but latch failed rollback.
// Collect the compensation failures rather than retaining only the first
// RollbackError in a compound setup result. Setup-only causes must not
// become sticky cleanup failures.

func (m *Manager) recordNetworkSetupFailure(err error) error {
	if failure := c.NetworkCompensationFailures(err); failure != nil {
		return errors.Join(err, m.recordCleanupFailure(failure))
	}
	return err
}

func (m *Manager) Wait() <-chan struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dev == nil {
		ch := make(chan struct{})
		close(ch)
		return ch
	}
	return m.dev.Wait()
}

func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := Status{Active: m.dev != nil, ConnectionState: "disconnected", ReceiveRecoveryState: "inactive", Interface: m.iface, LastError: m.lastErr}
	if s.Interface == "" {
		s.Interface = defaultTunnelName(runtime.GOOS)
	}
	if m.dev != nil && !m.startedAt.IsZero() {
		s.SessionStartedAt = m.startedAt.UTC().Format(time.RFC3339Nano)
	}
	if m.dev != nil {
		s.Internet = m.internet.current()
		s.Hiding = m.hidingStatus()
	}
	s.DNSNote = "System DNS is unchanged in this split-tunnel build."
	if m.pq != nil && m.dev != nil {
		st := m.pq.status()
		s.ContinuousPQ = st.State
		s.PQRenewals = st.Renewals
		if !st.RenewedAt.IsZero() {
			s.PQRenewedAt = st.RenewedAt.UTC().Format(time.RFC3339)
		}
	}
	if m.fullTunnel && m.dev != nil {
		s.FullTunnel, s.KillSwitch = true, true
		s.VPNDNSConfigured = m.vpnDNSConfigured
		s.IPv6 = "blocked"
		note := "Full tunnel: IPv4 routes and kill switch installed; IPv6 blocked."
		if m.ipv6 {
			s.IPv6 = "tunnel"
			note = "Full tunnel: IPv4 and IPv6 routes and kill switch installed."
		}
		s.DNSNote = note + " System DNS configuration unchanged."
		if s.VPNDNSConfigured {
			s.DNSNote = note + " Profile VPN DNS configured."
		}
		if m.fullTunnelGuardLost.Load() {
			s.KillSwitch = false
			s.VPNDNSConfigured = false
			s.DNSNote = "Full tunnel routes active, but the Windows kill switch FAILED verification; leak protection is not confirmed."
		}
	}
	if m.carrier != nil {
		s.Carrier = m.carrier.status()
	} else if m.dev != nil {
		s.Carrier = CarrierStatus{Mode: "direct", Running: true}
	}
	if m.core != nil {
		s.RuntimeEvidenceAvailable = true
		s.Runtime = m.core.runtimeEvidence()
		s.MorphPaddingDecisions, s.MorphPaddedPackets, s.MorphPaddingBytes = m.core.packetRuntime.PaddingCounters()
		s.CoreInboundPackets = m.core.inboundPackets.Load()
		s.CoreOutboundPackets = m.core.outboundPackets.Load()
		s.CoreDroppedPackets = m.core.droppedPackets.Load()
		s.CoreInboundWriteErrors = m.core.inboundWriteErrors.Load()
		s.CoreInboundUncertainPackets = m.core.inboundUncertainPackets.Load()
		research := m.core.packetRuntime.ResearchSnapshot()
		s.ResearchStarted, s.ResearchCompleted, s.ResearchRejected = research.Started, research.Completed, research.Rejected
		s.Mobility = m.mobility.statuses()
		if ap, mob, carrier := m.autopilot.snapshot(); ap != nil {
			s.Autopilot, s.Mobility = ap, mob
			if carrier != nil {
				// Report the transport Autopilot is actually using.
				s.Carrier = carrier.status()
			}
		}
		s.Modules = coreruntime.ModuleStatuses(m.composition())
	}
	if m.dev == nil {
		if m.cleanupErr != nil {
			s.ConnectionState = "cleanup_failed"
			s.StatusHint = "Verify network state before restarting Chimera."
		}
		return s
	}
	select {
	case <-m.dev.Wait():
		s.ConnectionState = "backend_stopped"
		s.Carrier.Running = false
		s.Carrier.AuthenticatedEvidence = false
		s.VPNDNSConfigured = false
		if s.FullTunnel {
			s.DNSNote = "Backend stopped; current VPN DNS evidence unavailable."
		}
		s.LastError = "backend device has stopped"
		return s
	default:
	}
	raw, err := m.dev.IpcGet()
	if err != nil {
		s.ConnectionState = "status_unavailable"
		s.VPNDNSConfigured = false
		if s.FullTunnel {
			s.DNSNote = "Backend status unavailable; current VPN DNS evidence unavailable."
		}
		s.LastError = redactBackendLog(err.Error())
		return s
	}
	s = applyHandshakeStatus(s, raw, m.startedAt, time.Now(), m.expectsHandshake)
	s = m.second.addTo(s, time.Now())
	s.ReceiveRecoveryState = "not_available"
	if m.rxRecovery != nil {
		state := m.rxRecovery.State()
		s.ReceiveRecoveryState = receiveRecoveryStateLabel(state, s.CoreInboundPackets, m.rxRecovery.InboundBaseline())
		switch state {
		case rxRecovering:
			s.Connected = false
			s.ConnectionState = "receive_recovering"
			s.StatusHint = "UDP receive recovery in progress; delivery not established."
		case rxFailed:
			s.Connected = false
			s.ConnectionState = "receive_recovery_failed"
			s.StatusHint = "UDP receive recovery exhausted; disconnect and investigate."
		case rxRebound:
			if s.CoreInboundPackets <= m.rxRecovery.InboundBaseline() {
				s.Connected = false
				s.ConnectionState = "receive_rebound_unverified"
				s.StatusHint = "UDP sockets rebound; awaiting fresh inbound tunnel packets."
			} else {
				s.StatusHint += " Inbound tunnel packets resumed after rebind; verify fresh endurance probes."
			}
		}
	}
	if s.Carrier.StoppedUnexpectedly {
		s.Connected = false
		s.ConnectionState = "carrier_stopped"
		s.VPNDNSConfigured = false
		if s.FullTunnel {
			s.DNSNote = "Carrier stopped; current VPN DNS evidence unavailable."
		}
		s.StatusHint = "Managed carrier stopped; disconnect and check carrier configuration."
	} else if s.Carrier.Connecting {
		// Supervised carrier with no established instance: never report a
		// stale handshake as a live connection while the carrier is down.
		s.Connected = false
		s.ConnectionState = "carrier_connecting"
		s.StatusHint = "Managed carrier is connecting to the server with its configured credentials; traffic resumes automatically once it is reachable."
	}
	return s
}

// This read-only display never converts local receipt into proof of remote
// reachability. Recovery remains owned by the independent Core policy.
func receiveRecoveryStateLabel(state uint32, inbound, baseline uint64) string {
	switch state {
	case 0:
		return "ready"
	case rxRecovering:
		return "recovering"
	case rxFailed:
		return "exhausted"
	case rxRebound:
		if inbound > baseline {
			return "local_inbound_resumed"
		}
		return "rebound_unverified"
	default:
		return "unknown"
	}
}

// A running local device is not a confirmed VPN session. Recent handshakes
// are evidence of authentication, not proof of current end-to-end reachability.
func applyHandshakeStatus(s Status, raw string, started, now time.Time, expectsHandshake bool) Status {
	const recentWindow = 180 * time.Second
	const initialWait = 15 * time.Second
	var peerSeen bool
	var handshakeSeen bool
	scanner := bufio.NewScanner(strings.NewReader(raw))
	for scanner.Scan() {
		key, value, ok := strings.Cut(scanner.Text(), "=")
		if !ok {
			continue
		}
		switch key {
		case "public_key":
			s.PeerCount++
			peerSeen = true
			handshakeSeen = false
		case "rx_bytes":
			n, _ := strconv.ParseUint(value, 10, 64)
			s.RxBytes += n
		case "tx_bytes":
			n, _ := strconv.ParseUint(value, 10, 64)
			s.TxBytes += n
		case "last_handshake_time_sec":
			if !peerSeen || handshakeSeen {
				continue
			}
			handshakeSeen = true
			n, err := strconv.ParseInt(value, 10, 64)
			if err != nil || n <= 0 || n > now.Unix() {
				continue
			}
			if n > s.LastHandshakeUnix {
				s.LastHandshakeUnix = n
			}
			if now.Sub(time.Unix(n, 0)) <= recentWindow {
				s.RecentHandshakePeers++
			}
		}
	}
	if err := scanner.Err(); err != nil {
		s.ConnectionState = "status_unavailable"
		s.LastError = err.Error()
		return s
	}
	if s.RecentHandshakePeers > 0 {
		s.Connected = true
		s.ConnectionState = "authenticated"
		if s.RecentHandshakePeers < s.PeerCount {
			s.ConnectionState = "partially_authenticated"
			s.StatusHint = "Some peers have no recent handshake."
		}
	} else if s.LastHandshakeUnix > 0 {
		s.ConnectionState = "handshake_stale"
		s.StatusHint = "No recent handshake. An idle tunnel may need traffic to renew its session."
	} else if expectsHandshake && now.Sub(started) >= initialWait {
		s.ConnectionState = "no_handshake"
		s.StatusHint = "No handshake: check the server endpoint, UDP firewall, keys and that both sides use the same AmneziaWG profile."
	} else {
		s.ConnectionState = "awaiting_handshake"
		s.StatusHint = "Tunnel started; awaiting authenticated peer traffic."
	}
	return s
}

func ReadSecureConfig(path string) ([]byte, error) {
	return winsecret.ReadPrivateFile(path, int64(maxConfigBytes))
}

// defaultTunnelName is the tunnel's name when none was asked for. macOS only
// takes "utun" and adds the next free number itself.
func defaultTunnelName(goos string) string {
	switch goos {
	case "windows":
		return "Chimera"
	case "darwin":
		return "utun"
	case "android":
		return "tun"
	}
	return "chimera0"
}

func validInterfaceName(s string) bool { return profile.ValidInterfaceName(s) }

// Every managed carrier, including TCP/TLS, is admitted by the application
// manager; carrier-specific validation happens in validateCarrierMode.
func validateManagerCarrierAdmission(carrier CarrierConfig) error {
	return nil
}

// peerHandshakes reads, directly from the device, the completion time of each
// configured peer's most recent cryptographic handshake. The device is created
// fresh for every connection, so each reported handshake belongs to the
// current session; a peer without one is omitted. This is per-peer evidence,
// not the aggregate Status field.
func (m *Manager) peerHandshakes() ([]time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dev == nil {
		return nil, errors.New("backend device is not running")
	}
	select {
	case <-m.dev.Wait():
		return nil, errors.New("backend device has stopped")
	default:
	}
	raw, err := m.dev.IpcGet()
	if err != nil {
		return nil, errors.New("backend handshake state unavailable")
	}
	return parsePeerHandshakes(raw, time.Now())
}

// parsePeerHandshakes takes one handshake per peer from UAPI get output. A
// zero, future or malformed handshake time is not evidence and is dropped.
func parsePeerHandshakes(raw string, now time.Time) ([]time.Time, error) {
	type peer struct {
		sec, nsec         int64
		haveSec, haveNsec bool
	}
	var peers []peer
	scanner := bufio.NewScanner(strings.NewReader(raw))
	for scanner.Scan() {
		key, value, ok := strings.Cut(scanner.Text(), "=")
		if !ok {
			continue
		}
		switch key {
		case "public_key":
			peers = append(peers, peer{})
		case "last_handshake_time_sec", "last_handshake_time_nsec":
			if len(peers) == 0 {
				continue
			}
			p := &peers[len(peers)-1]
			n, err := strconv.ParseInt(value, 10, 64)
			if err != nil || n < 0 {
				continue
			}
			if key == "last_handshake_time_sec" && !p.haveSec {
				p.sec, p.haveSec = n, true
			} else if key == "last_handshake_time_nsec" && !p.haveNsec && n < int64(time.Second) {
				p.nsec, p.haveNsec = n, true
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	var out []time.Time
	for _, p := range peers {
		if !p.haveSec || p.sec == 0 {
			continue
		}
		at := time.Unix(p.sec, p.nsec)
		if at.After(now) {
			continue
		}
		out = append(out, at)
	}
	return out, nil
}

// composition describes what this session activated, for Status.Modules.
// Called with m.mu held.
func (m *Manager) composition() coreruntime.Composition {
	caps := c.Capabilities{Supported: c.CapabilityEvents}
	mode := ""
	if m.carrier != nil {
		mode = m.carrier.status().Mode
	}
	mobility, configured := m.mobility != nil, m.mobilityConfigured
	ap, apMobility, apCarrier := m.autopilot.snapshot()
	if ap != nil {
		mobility = len(apMobility) != 0
		configured = configured && ap.Active == "direct" // spare endpoints only matter on direct UDP
		if apCarrier != nil {
			mode = apCarrier.status().Mode
		}
	}
	if mobility {
		caps.Supported |= c.CapabilityPeers
	}
	autopilotOn := ap != nil || len(m.autopilotServers) != 0
	quic, tls := mode == "quic" || mode == "http3" || mode == "masque", mode == "tls" || mode == "tcp"
	for _, sc := range m.autopilotServers {
		switch sc.status().Mode {
		case "quic", "http3":
			quic = true
		case "tls":
			tls = true
		}
	}
	return coreruntime.Composition{
		Features: m.features, Config: m.core.config, Backend: caps,
		Interposer: m.core != nil, Mobility: mobility, MobilityConfigured: configured,
		HostServices: coreruntime.HostServices{
			PQ: m.pq != nil,
			// Every host (desktop app, server) observes the session.
			Diagnostics: true,
			QUIC:        quic,
			TLS:         tls,
			QUICReady:   ap != nil,
			TLSReady:    ap != nil,
			Netguard:    m.fullTunnel && (runtime.GOOS == "linux" || runtime.GOOS == "darwin" || runtime.GOOS == "android"),
			Protection:  m.fullTunnel && runtime.GOOS == "windows",
			Autopilot:   autopilotOn,
			Disguise:    autopilotOn && m.autopilotDisguise,
		},
	}
}

// nativeTunLUID is the NET_LUID of a native Windows tunnel adapter, taken
// from the device itself rather than looked up by display name. Other
// devices have none.
func nativeTunLUID(t awgtun.Device) uint64 {
	if n, ok := t.(interface{ LUID() uint64 }); ok {
		return n.LUID()
	}
	return 0
}

// clientPinsEndpoint reports whether a device keeps its configured server
// endpoint instead of following the source address of the server's replies:
// every full-tunnel client.
func clientPinsEndpoint(cfg Config) bool {
	return cfg.Interface.Carrier.Role != "server" && fullTunnelRequested(cfg)
}
