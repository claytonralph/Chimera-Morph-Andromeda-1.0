// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	coreprofile "chimera.dev/configengine/profile"
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"chimera.dev/awgadapter"
	"chimera.dev/chimeraapp/internal/sessiondiagnostics"
	"chimera.dev/chimeraapp/offline/directsetup"
	"chimera.dev/platform"
)

func main() {
	if len(os.Args) == 2 && (os.Args[1] == "version" || os.Args[1] == "--version" || os.Args[1] == "-version") {
		fmt.Println("Chimera server", serverVersion)
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "ordinary-add" {
		if err := runOrdinaryAdd(os.Args[2:], os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "ordinary-revoke" {
		if err := runOrdinaryRevocation(os.Args[2:], os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "ordinary-enrol" {
		if err := runOrdinaryEnrolment(os.Args[2:], os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	configPath := flag.String("config", "/etc/chimera/server.conf", "server configuration file")
	iface := flag.String("interface", "chimera0", "TUN interface name")
	initConfig := flag.Bool("init-config", false, "create a protected customised starter server configuration")
	initDirect := flag.Bool("init-direct-config", false, "create an ordinary direct split-tunnel starter for desktop quick connect")
	clientPublicKey := flag.String("client-public-key", "", "enrol the desktop public key when creating a new ordinary direct configuration")
	initRuntime := flag.Bool("init-direct-morph-genome-config", false, "create a direct split-tunnel starter with existing Morph, Genome and local BioCore/Mobility observations enabled")
	genKeys := flag.Bool("generate-keys", false, "print a new key pair")
	genProfile := flag.Bool("generate-profile", false, "print matched Chimera profile; apply once to both endpoints")
	check := flag.Bool("check", false, "validate the configuration without starting the tunnel")
	checkGatewayPolicy := flag.String("check-gateway-policy", "", "check generated ordinary IPv4 gateway transaction against kernel without installation")
	gatewayEgress := flag.String("check-gateway", "", "read-only ordinary IPv4 gateway prerequisite check for an explicit egress interface")
	reviewGateway := flag.String("inspect-gateway-policy-digest", "", "read-only gateway policy review fingerprint for explicit egress interface; does not approve or activate policy")
	expectedGatewayPolicy := flag.String("gateway-policy-digest", "", "independently reviewed gateway policy fingerprint; requires gateway prerequisite observation")
	observeGateway := flag.String("require-gateway-prerequisites", "", "ordinary IPv4 server: observe administrator-managed forwarding prerequisites and stop on loss; no firewall or NAT activation")
	renderGateway := flag.String("render-gateway-policy", "", "render a candidate ordinary IPv4 forwarding policy for administrator review; never installs it")
	natGateway := flag.String("gateway", "auto", "internet gateway (NAT) for VPN clients through this egress interface; 'auto' uses the default route, 'off' disables")
	enduranceSetup := flag.Bool("endurance-setup", false, "create a dedicated endurance peer configuration and run it")
	enduranceProbe := flag.Bool("endurance-probe", false, "enable the tunnel-only nonce probe")
	diagnosticBundle := flag.String("diagnostic-bundle", "", "write a redacted diagnostic ZIP to a new local file at session termination")
	flag.Parse()
	if runAutopilotIssue() {
		return
	}
	if flag.NArg() != 0 {
		log.Fatal("unexpected positional arguments; use -h for available options")
	}
	if *natGateway == "" {
		log.Fatal("gateway requires auto, off or an explicit egress interface")
	}
	natGatewayExplicit := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "gateway" {
			natGatewayExplicit = true
		}
	})
	gatewayRuntimeRequested := false
	gatewayRuntimeExclusive := true
	gatewayDigestRequested := false
	flag.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "require-gateway-prerequisites":
			gatewayRuntimeRequested = true
		case "gateway-policy-digest":
			gatewayDigestRequested = true
		case "config", "interface", "diagnostic-bundle":
		default:
			gatewayRuntimeExclusive = false
		}
	})
	if gatewayDigestRequested && (!gatewayRuntimeRequested || !platform.ValidGatewayPolicyReviewFingerprint(*expectedGatewayPolicy)) {
		log.Fatal("gateway policy digest requires an explicit valid review fingerprint and gateway prerequisite observation")
	}
	if gatewayRuntimeRequested && (!gatewayRuntimeExclusive || *observeGateway == "" || flag.NArg() != 0) {
		log.Fatal("gateway prerequisite observation requires ordinary standalone server operation and an explicit egress interface")
	}
	gatewayRequested := false
	gatewayExclusive := true
	flag.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "check-gateway", "render-gateway-policy", "inspect-gateway-policy-digest", "check-gateway-policy":
			gatewayRequested = true
		case "config", "interface":
		default:
			gatewayExclusive = false
		}
	})
	if gatewayRequested {
		selected := 0
		flag.Visit(func(f *flag.Flag) {
			if f.Name == "check-gateway" || f.Name == "render-gateway-policy" || f.Name == "inspect-gateway-policy-digest" || f.Name == "check-gateway-policy" {
				selected++
			}
		})
		if !gatewayExclusive || selected != 1 || (*gatewayEgress == "" && *renderGateway == "" && *reviewGateway == "" && *checkGatewayPolicy == "") || flag.NArg() != 0 {
			log.Fatal("gateway operations require exactly one non-empty egress interface and are standalone read-only operations")
		}
		_, cfg, err := loadValidatedServerProfile(*configPath)
		if err != nil {
			log.Fatal(err)
		}
		if err := validateOrdinaryGatewayProfile(cfg); err != nil {
			log.Fatal(err)
		}
		if *checkGatewayPolicy != "" {
			if os.Geteuid() != 0 {
				log.Fatal("kernel gateway policy check requires administrator privileges")
			}
			if err := checkOrdinaryGatewayPolicy(cfg, *iface, *checkGatewayPolicy); err != nil {
				log.Fatal(err)
			}
			fmt.Println("Gateway policy kernel check passed; no firewall policy installed, no forwarding or service started.")
			return
		}
		if *reviewGateway != "" {
			candidate, err := renderOrdinaryGatewayPolicy(cfg, *iface, *reviewGateway)
			if err != nil {
				log.Fatal(err)
			}
			digest, err := platform.IPv4GatewayPolicyReviewFingerprint(candidate)
			if err != nil {
				log.Fatal(err)
			}
			fmt.Println("Unapproved review fingerprint:", digest)
			fmt.Println("Inspect live rules independently; fingerprint alone does not verify policy semantics or WAN connectivity.")
			return
		}
		if *renderGateway != "" {
			policy, err := renderOrdinaryGatewayPolicy(cfg, *iface, *renderGateway)
			if err != nil {
				log.Fatal(err)
			}
			n, err := fmt.Print(policy)
			if err != nil || n != len(policy) {
				log.Fatal("gateway policy output incomplete")
			}
			return
		}
		if err := platform.IPv4GatewayAddressPreflight(*iface, cfg.Interface.Addresses[0]); err != nil {
			log.Fatal(err)
		}
		if err := platform.IPv4GatewayPreflight(*iface, *gatewayEgress); err != nil {
			log.Fatal(err)
		}
		fmt.Println("Ordinary IPv4 gateway prerequisites observed: authorised profile, non-overlapping local subnets, unused tunnel interface, egress IPv4 address, forwarding settings, main-table default route.")
		fmt.Println("Read-only check: NAT, firewall isolation, policy routing, DNS, IPv6 protection and WAN connectivity are NOT verified. No service started.")
		return
	}
	if err := validateServerOperationFlags(flag.CommandLine); err != nil {
		log.Fatal(err)
	}
	peerSupplied := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "client-public-key" {
			peerSupplied = true
		}
	})
	if peerSupplied && (!*initDirect || *clientPublicKey == "") {
		log.Fatal("--client-public-key requires --init-direct-config and a non-empty public key")
	}
	if (*initDirect || *initRuntime) && (*initConfig || (*initDirect && *initRuntime) || *genProfile || *genKeys || *check || *enduranceSetup || *enduranceProbe || *diagnosticBundle != "") {
		log.Fatal("direct starter modes are mutually exclusive standalone configuration creation operations")
	}
	if *enduranceSetup {
		if err := setupEndurance(*configPath); err != nil {
			log.Fatal(err)
		}
		*enduranceProbe = true
	}

	if *genProfile {
		profile, err := awgadapter.GenerateProfile()
		if err != nil {
			log.Fatal(err)
		}
		fmt.Print(profile)
		return
	}
	if *genKeys {
		pair, err := coreprofile.GenerateKeyPair()
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("PrivateKey = %s\nPublicKey = %s\n", pair.PrivateKey, pair.PublicKey)
		return
	}
	if *initConfig || *initDirect || *initRuntime {
		if _, err := os.Stat(*configPath); err == nil {
			log.Fatalf("refusing to overwrite existing config: %s", *configPath)
		}
		pair, err := coreprofile.GenerateKeyPair()
		if err != nil {
			log.Fatal(err)
		}
		body := directsetup.ServerStarter(pair.PrivateKey)
		if peerSupplied {
			body, err = enrolledDirectProfile(pair, *clientPublicKey)
			if err != nil {
				log.Fatal(err)
			}
		}
		var profile string
		if *initRuntime {
			body = directsetup.ServerStarterWithRuntime(pair.PrivateKey)
		} else if !*initDirect {
			profile, err = awgadapter.GenerateProfile()
			if err != nil {
				log.Fatal(err)
			}
			// Preserve the existing customised setup path without silently
			// substituting it for an ordinary direct configuration.
			body = fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s\nListenPort = %d\nMTU = %d\n%s\n[Peer]\nPublicKey = REPLACE_WITH_CLIENT_PUBLIC_KEY\nAllowedIPs = %s\n\n", pair.PrivateKey, directsetup.ServerAddress, directsetup.Port, directsetup.MTU, profile, directsetup.ClientPeer)
		}
		if err := os.MkdirAll(filepath.Dir(*configPath), 0700); err != nil {
			log.Fatal(err)
		}
		if peerSupplied {
			// A completed ordinary profile must be consumable by the
			// same secure reader used by server startup before publication.
			if err := publishEnrolledServerProfile(*configPath, body); err != nil {
				log.Fatal(err)
			}
		} else {
			f, err := os.OpenFile(*configPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if err != nil {
				log.Fatal(err)
			}
			if _, err := f.WriteString(body); err != nil {
				_ = f.Close()
				_ = os.Remove(*configPath)
				log.Fatal(err)
			}
			if err := f.Close(); err != nil {
				_ = os.Remove(*configPath)
				log.Fatal(err)
			}
		}
		fmt.Printf("Created %s\nServer public key: %s\n", *configPath, pair.PublicKey)
		if peerSupplied {
			fmt.Println("Client public key enrolled; configuration validated. Service not started.")
		} else {
			fmt.Println("Replace the peer PublicKey placeholder before starting the service.")
		}
		if *initRuntime {
			fmt.Println("Direct split-tunnel with Morph, Genome and local BioCore/Mobility observations selected. Match this explicit mode in the desktop. No full-internet routing or continuous PQ is enabled.")
		} else if *initDirect {
			fmt.Println("Ordinary direct split-tunnel mode selected. BioCore local health and Mobility observations are enabled. Use desktop quick connect; no custom transport settings, full internet routing, or continuous PQ are enabled.")
		} else {
			fmt.Println("Customised mode selected. Import a matching client profile; do not use desktop quick connect.")
			fmt.Println("Copy the following profile into the client [Interface] section:")
			fmt.Print(profile)
		}
		return
	}
	profile, cfg, err := loadValidatedServerProfile(*configPath)
	if err != nil {
		log.Fatal(err)
	}
	if *check {
		mode := cfg.Interface.Carrier.Mode
		if mode == "" || mode == "direct" {
			mode = "direct UDP"
		}
		fmt.Printf("Configuration valid: %d peer(s), %d address(es), backend UDP port %d, carrier %s (configuration only)\n", len(cfg.Peers), len(cfg.Interface.Addresses), cfg.Interface.ListenPort, mode)
		fmt.Println("Configuration validation does not establish protected routing, Netguard, DNS enforcement or continuous PQ.")
		return
	}
	if os.Geteuid() != 0 {
		log.Fatal("root privileges are required for TUN and network configuration")
	}
	var gatewayPolicyCheck func() error
	if gatewayRuntimeRequested {
		if err := validateOrdinaryGatewayProfile(cfg); err != nil {
			log.Fatal(err)
		}
		if err := platform.IPv4GatewayAddressPreflight(*iface, cfg.Interface.Addresses[0]); err != nil {
			log.Fatal(err)
		}
		if err := platform.IPv4GatewayPreflight(*iface, *observeGateway); err != nil {
			log.Fatal(err)
		}
	}
	if gatewayDigestRequested {
		candidate, err := renderOrdinaryGatewayPolicy(cfg, *iface, *observeGateway)
		if err != nil {
			log.Fatal(err)
		}
		gatewayPolicyCheck, err = platform.NewIPv4GatewayPolicyReviewObserver(candidate, *expectedGatewayPolicy)
		if err != nil {
			log.Fatal(err)
		}
	}
	var gateway serverGatewayObserver
	var gatewayErr error
	manager := awgadapter.NewManager(func(level, message string) { log.Printf("[%s] %s", level, message) })
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	managed := awgadapter.NewApplicationManager(manager)
	observation, err := sessiondiagnostics.New(managed, func(state string) {
		log.Printf("Canonical connection observation: %s (advisory)", state)
	})
	if err != nil {
		log.Fatal("diagnostics initialization failed")
	}
	sample := func(c context.Context) {
		gateway.sample(cancel)
		observation.Sample(c)
	}

	auxiliaries := serverAuxiliaries{confirmReady: func() error { return confirmServerOwner(ctx, managed) }}
	var natCleanup func() error
	var startupErr, auxiliaryErr error
	var probeStats enduranceProbeStats
	var acquireProbe func() (net.Listener, error)
	if *enduranceProbe {
		if len(cfg.Interface.Addresses) == 0 {
			log.Fatal("endurance probe needs the server's tunnel address")
		}
		tunnelAddr := cfg.Interface.Addresses[0].Addr()
		acquireProbe = func() (net.Listener, error) { return listenEndurance(tunnelAddr) }
	}
	service := newDeviceService(startAdBlocker(ctx))
	serviceSocket := os.Getenv("NOTIFY_SOCKET")
	err = runServerSession(ctx, managed, profile, *iface, 15*time.Second, func() {
		if gatewayRuntimeRequested {
			startupErr = gateway.start(func() (func() error, error) {
				check, err := platform.NewIPv4GatewayPrerequisiteObserver(*iface, *observeGateway, cfg.Interface.Addresses[0])
				if err != nil {
					return nil, err
				}
				combined := func() error {
					if err := check(); err != nil {
						return err
					}
					if gatewayPolicyCheck != nil {
						return gatewayPolicyCheck()
					}
					return nil
				}
				if err := combined(); err != nil {
					return nil, err
				}
				return combined, nil
			})
			if startupErr != nil {
				cancel()
				return
			}
			log.Print("Gateway forwarding prerequisites observed (NAT, firewall and WAN not attested)")
		}
		if startupErr = confirmServerOwner(ctx, managed); startupErr != nil {
			cancel()
			return
		}
		if shouldInstallGateway(gatewayRuntimeRequested, *natGateway) {
			logGateway = log.Printf
			cleanupNAT, natErr := installGateway(cfg, manager.Status().Interface, *natGateway, *enduranceProbe)
			if natErr != nil {
				if gatewayStartupMustStop(natGatewayExplicit, natErr) {
					startupErr = natErr
					cancel()
					return
				}
				log.Printf("Internet gateway not active: %v (tunnel still runs; clients reach only this server)", natErr)
			} else {
				natCleanup = cleanupNAT
			}
		}
		startupErr = auxiliaries.start(ctx, cancel, sample, serviceSocket, acquireProbe,
			func(l net.Listener) error {
				return serveEndurancePeerStats(l, enrolledPeer(cfg), &probeStats, service)
			}, func() {
				s := manager.Status()
				log.Printf("Endurance: state=%s rx=%d tx=%d handshake=%d inbound=%d outbound=%d dropped=%d write_errors=%d uncertain=%d accepted=%d ok=%d failed=%d rejected=%d", s.ConnectionState, s.RxBytes, s.TxBytes, s.LastHandshakeUnix, s.CoreInboundPackets, s.CoreOutboundPackets, s.CoreDroppedPackets, s.CoreInboundWriteErrors, s.CoreInboundUncertainPackets, probeStats.accepted.Load(), probeStats.succeeded.Load(), probeStats.failed.Load(), probeStats.rejected.Load())
			})
		if startupErr != nil {
			log.Print("Server auxiliary startup failed; stopping session")
			cancel()
			return
		}
		if auxiliaries.ready {
			log.Printf("Chimera server active on %s", *iface)
		}
	}, func() {
		auxiliaryErr = auxiliaries.stop()
		gatewayErr = gateway.stop()
		if natCleanup != nil {
			gatewayErr = errors.Join(gatewayErr, natCleanup())
			natCleanup = nil
		}
		status := manager.Status()
		if rx := status.Carrier.HTTP3Receive; rx != nil {
			log.Printf("Carrier evidence: mode=%s role=%s running=%t authenticated_evidence=%t healthy_paths=%d oversize_drops=%d h3_enqueued=%d h3_overflow=%d h3_abandoned=%d h3_forwarded=%d h3_write_errors=%d h3_invalid=%d h3_stale=%d h3_high_water=%d h3_queue_depth=%d", status.Carrier.Mode, status.Carrier.Role, status.Carrier.Running, status.Carrier.AuthenticatedEvidence, status.Carrier.HealthyPaths, status.Carrier.OversizeDrops, rx.Enqueued, rx.Overflow, rx.Abandoned, rx.Forwarded, rx.WriteErrors, rx.Invalid, rx.Stale, rx.HighWater, rx.QueueDepth)
		} else {
			log.Printf("Carrier evidence: mode=%s role=%s running=%t authenticated_evidence=%t healthy_paths=%d oversize_drops=%d", status.Carrier.Mode, status.Carrier.Role, status.Carrier.Running, status.Carrier.AuthenticatedEvidence, status.Carrier.HealthyPaths, status.Carrier.OversizeDrops)
		}
		log.Printf("Connection evidence: active=%t connected=%t state=%s handshake=%d hint=%q", status.Active, status.Connected, status.ConnectionState, status.LastHandshakeUnix, status.StatusHint)
		log.Printf("Core final counters: inbound=%d outbound=%d dropped=%d write_errors=%d uncertain=%d", status.CoreInboundPackets, status.CoreOutboundPackets, status.CoreDroppedPackets, status.CoreInboundWriteErrors, status.CoreInboundUncertainPackets)
		log.Printf("Morph final counters: decisions=%d padded=%d extra_bytes=%d", status.MorphPaddingDecisions, status.MorphPaddedPackets, status.MorphPaddingBytes)
		log.Printf("Runtime evidence: genome_decisions=%d genome_peers=%d budget_bytes=%d send_batches=%d send_failures=%d authenticated=%d timing_batches=%d observer_batches=%d", status.Runtime.GenomeDecisions, status.Runtime.GenomeReadyPeers, status.Runtime.GenomeBudgetBytes, status.Runtime.LocalSendBatches, status.Runtime.LocalSendFailures, status.Runtime.AuthenticatedPeerPackets, status.Runtime.TimingBatches, status.Runtime.ObserverBatches)
		log.Printf("BioCore evidence: survival_peers=%d survival_events=%d memory_peers=%d memory_samples=%d memory_inbound=%d memory_errors=%d", status.Runtime.SurvivalActivePeers, status.Runtime.SurvivalEvents, status.Runtime.MemoryActivePeers, status.Runtime.MemorySamples, status.Runtime.MemoryInboundPeers, status.Runtime.MemoryLocalErrors)
		log.Printf("Mobility evidence: observed_peers=%d endpoint_changes=%d configured_matches=%d", status.Runtime.MobilityObservedPeers, status.Runtime.MobilityEndpointChanges, status.Runtime.MobilityConfiguredMatches)
		log.Printf("Transport evidence: retries=%d exhausted=%d handshakes=%d", status.Runtime.TransportRetries, status.Runtime.TransportExhausted, status.Runtime.TransportHandshakes)
	})
	// Take a final observation after teardown, including a failed admission.
	observation.Final(true)
	if *diagnosticBundle != "" {
		if e := writeDiagnosticBundle(*diagnosticBundle, observation); e != nil {
			log.Print("Diagnostic export unavailable (path must be new and evidence valid)")
		} else {
			log.Print("Redacted diagnostic bundle written")
		}
	}
	err = errors.Join(err, startupErr, auxiliaryErr, gatewayErr)
	if code := serverExitCode(err, manager.Status().CleanupUnconfirmed()); code != 0 {
		if code == exitCleanupUnconfirmed {
			log.Print("Native cleanup unconfirmed; automatic service restart must remain blocked until operator reconciliation")
		}
		if err != nil {
			log.Print(err)
		}
		os.Exit(code)
	}
}
