// SPDX-License-Identifier: Apache-2.0

// Legacy profile field syntax, separated from backend wire command compilation.
package profilefields

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	core "chimera.dev/configengine/profile"
)

const (
	MaxConfigBytes        = 1 << 20
	maxPeers              = 256
	MaxAllowedPrefixes    = 256
	maxInterfaceAddresses = 16
	maxDNSServers         = 16
)

type InterfaceConfig struct {
	core.InterfaceConfig
	AWG map[string]string
}

// PQProfile holds the continuous-PQ settings of one profile.
type PQProfile = core.PQProfile

type PeerConfig = core.PeerConfig

type Config struct {
	Interface InterfaceConfig
	Peers     []PeerConfig
	peerByKey map[string]PeerConfig
}

// ParseModel interprets legacy profile text without constructing a backend SET stream.
// All syntax, identity, compatibility extension and carrier checks are shared.
func ParseModel(input string) (core.Config, error) {
	out, err := ParseFields(input, false)
	if err != nil {
		return core.Config{}, err
	}
	return out.Model(), nil
}

// ValidateApplicationModel returns typed application configuration only.
func ValidateApplicationModel(input string, observationDefaults bool) (core.Config, error) {
	out, err := ParseFields(input, observationDefaults)
	if err != nil {
		return core.Config{}, err
	}
	model := out.Model()
	if err := model.ValidateNativeApplication(); err != nil {
		return core.Config{}, err
	}
	return model, nil
}

func ParseFields(input string, localDefaults bool) (Config, error) {
	var out Config
	if len(input) == 0 || len(input) > MaxConfigBytes {
		return out, fmt.Errorf("configuration must be between 1 byte and %d bytes", MaxConfigBytes)
	}
	// Match the private profile input boundary and support UTF-8 files
	// exported by Windows editors. Only a leading BOM is recognised.
	if !utf8.ValidString(input) || strings.ContainsRune(input, 0) {
		return out, fmt.Errorf("configuration must be UTF-8 text without NUL bytes")
	}
	input = strings.TrimPrefix(input, "\ufeff")
	out.Interface.MTU = 1420
	out.Interface.AutoRoutes = true
	out.Interface.ChimeraMaxPadding = 64
	out.Interface.ChimeraHourlyBudget = 64 << 20
	out.Interface.AWG = make(map[string]string)
	var section string
	var currentPeer *PeerConfig
	var allRuntime bool
	interfaceSeen := false
	seenInterface := map[string]bool{}
	seenPeer := map[string]bool{}
	totalAllowedPrefixes := 0

	for lineNo, raw := range strings.Split(input, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = strings.TrimSpace(line[:i])
			if line == "" {
				continue
			}
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			name := strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			switch name {
			case "interface":
				if interfaceSeen {
					return out, fmt.Errorf("line %d: duplicate [Interface] section", lineNo+1)
				}
				interfaceSeen = true
				section = "interface"
				currentPeer = nil
			case "peer":
				if !interfaceSeen {
					return out, fmt.Errorf("line %d: [Interface] must appear before [Peer]", lineNo+1)
				}
				if len(out.Peers) >= maxPeers {
					return out, fmt.Errorf("line %d: maximum of %d peers exceeded", lineNo+1, maxPeers)
				}
				section = "peer"
				out.Peers = append(out.Peers, PeerConfig{})
				currentPeer = &out.Peers[len(out.Peers)-1]
				seenPeer = map[string]bool{}
			default:
				return out, fmt.Errorf("line %d: unsupported section [%s]", lineNo+1, name)
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || section == "" {
			return out, fmt.Errorf("line %d: expected key = value inside a section", lineNo+1)
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		if key == "" || value == "" {
			return out, fmt.Errorf("line %d: empty key or value", lineNo+1)
		}

		if section == "interface" {
			repeatable := key == "address" || key == "dns"
			if seenInterface[key] && !repeatable {
				return out, fmt.Errorf("line %d: duplicate interface key %q", lineNo+1, key)
			}
			seenInterface[key] = true
			switch key {
			case "privatekey":
				var err error
				out.Interface.PrivateKey, err = decodeKey(value)
				if err != nil {
					return out, fmt.Errorf("line %d: invalid PrivateKey: %w", lineNo+1, err)
				}
			case "listenport":
				n, err := strconv.ParseUint(value, 10, 16)
				if err != nil {
					return out, fmt.Errorf("line %d: invalid ListenPort: %w", lineNo+1, err)
				}
				out.Interface.ListenPort = uint16(n)
			case "fwmark":
				n, err := strconv.ParseUint(value, 0, 32)
				if err != nil {
					return out, fmt.Errorf("line %d: invalid FwMark: %w", lineNo+1, err)
				}
				out.Interface.FwMark = uint32(n)
			case "address":
				for _, item := range splitList(value) {
					if len(out.Interface.Addresses) >= maxInterfaceAddresses {
						return out, fmt.Errorf("line %d: maximum of %d interface addresses exceeded", lineNo+1, maxInterfaceAddresses)
					}
					p, err := netip.ParsePrefix(item)
					if err != nil {
						return out, fmt.Errorf("line %d: invalid Address %q: %w", lineNo+1, item, err)
					}
					if p.Bits() == 0 || p.Addr().Is4In6() || p.Addr().IsUnspecified() || p.Addr().IsMulticast() {
						return out, fmt.Errorf("line %d: unsupported tunnel address", lineNo+1)
					}
					out.Interface.Addresses = append(out.Interface.Addresses, p)
				}
			case "dns":
				for _, item := range splitList(value) {
					if len(out.Interface.DNS) >= maxDNSServers {
						return out, fmt.Errorf("line %d: maximum of %d DNS servers exceeded", lineNo+1, maxDNSServers)
					}
					a, err := netip.ParseAddr(item)
					if err != nil {
						return out, fmt.Errorf("line %d: DNS entries must be IP addresses: %w", lineNo+1, err)
					}
					out.Interface.DNS = append(out.Interface.DNS, a)
				}
			case "mtu":
				n, err := strconv.Atoi(value)
				if err != nil || n < 576 || n > 9000 {
					return out, fmt.Errorf("line %d: MTU must be between 576 and 9000", lineNo+1)
				}
				out.Interface.MTU = n
			case "table":
				if strings.EqualFold(value, "off") {
					out.Interface.AutoRoutes = false
				} else if strings.EqualFold(value, "auto") {
					out.Interface.AutoRoutes = true
				} else {
					return out, fmt.Errorf("line %d: only Table=off or Table=auto is supported", lineNo+1)
				}
			case "saveconfig":
				b, err := strconv.ParseBool(value)
				if err != nil {
					return out, fmt.Errorf("line %d: invalid SaveConfig: %w", lineNo+1, err)
				}
				if b {
					return out, fmt.Errorf("line %d: SaveConfig=true is unsupported; Chimera never writes configuration files", lineNo+1)
				}
			case "chimeraallruntime":
				b, err := strconv.ParseBool(value)
				if err != nil {
					return out, fmt.Errorf("line %d: invalid ChimeraAllRuntime: %w", lineNo+1, err)
				}
				allRuntime = b
			case "chimerapq":
				b, err := strconv.ParseBool(value)
				if err != nil {
					return out, fmt.Errorf("line %d: invalid ChimeraPQ: %w", lineNo+1, err)
				}
				out.Interface.ChimeraPQ = b
			case "pqcontrol":
				out.Interface.PQ.Control = value
			case "chimeramorph":
				b, err := strconv.ParseBool(value)
				if err != nil {
					return out, fmt.Errorf("line %d: invalid ChimeraMorph: %w", lineNo+1, err)
				}
				out.Interface.ChimeraMorph = b
			case "chimeragenome", "chimeraobserver", "chimerasafety", "chimeraevolution", "chimerasurvival", "chimeramemory", "chimeramobility", "chimeratransportcontrol":
				b, err := strconv.ParseBool(value)
				if err != nil {
					return out, fmt.Errorf("line %d: invalid %s", lineNo+1, key)
				}
				switch key {
				case "chimeragenome":
					out.Interface.ChimeraGenome = b
				case "chimeraobserver":
					out.Interface.ChimeraObserver = b
				case "chimerasafety":
					out.Interface.ChimeraSafety = b
				case "chimeraevolution":
					out.Interface.ChimeraEvolution = b
				case "chimerasurvival":
					out.Interface.ChimeraSurvival = b
				case "chimeramemory":
					out.Interface.ChimeraMemory = b
				case "chimeramobility":
					out.Interface.ChimeraMobility = b
				case "chimeratransportcontrol":
					out.Interface.ChimeraTransportControl = b
				}
			case "chimerahourlybudget":
				n, err := strconv.ParseUint(value, 10, 64)
				if err != nil || n > 1<<30 {
					return out, fmt.Errorf("line %d: ChimeraHourlyBudget must be 0..1073741824", lineNo+1)
				}
				out.Interface.ChimeraHourlyBudget = n
			case "chimeratokencapacity":
				n, err := strconv.ParseUint(value, 10, 64)
				if err != nil || n > MaxTokenCapacity {
					return out, fmt.Errorf("line %d: ChimeraTokenCapacity must be 0..%d", lineNo+1, MaxTokenCapacity)
				}
				out.Interface.ChimeraTokenCapacity = n
			case "chimeratokenrate":
				n, err := strconv.ParseUint(value, 10, 64)
				if err != nil || n > MaxTokenRate {
					return out, fmt.Errorf("line %d: ChimeraTokenRate must be 0..%d", lineNo+1, MaxTokenRate)
				}
				out.Interface.ChimeraTokenRate = n
			case "chimeramaxpadding":
				n, err := strconv.ParseUint(value, 10, 32)
				if err != nil || n > 256 {
					return out, fmt.Errorf("line %d: ChimeraMaxPadding must be 0..256", lineNo+1)
				}
				out.Interface.ChimeraMaxPadding = uint32(n)
			case "chimeratiming":
				b, err := strconv.ParseBool(value)
				if err != nil {
					return out, fmt.Errorf("line %d: invalid ChimeraTiming: %w", lineNo+1, err)
				}
				out.Interface.ChimeraTiming = b
			case "chimeratimingjitterus":
				n, err := strconv.ParseUint(value, 10, 32)
				if err != nil || n > 2000 {
					return out, fmt.Errorf("line %d: ChimeraTimingJitterUS must be 0..2000", lineNo+1)
				}
				out.Interface.TimingJitterUS = uint32(n)
			case "chimeratiminggapus":
				n, err := strconv.ParseUint(value, 10, 32)
				if err != nil || n > 5000 {
					return out, fmt.Errorf("line %d: ChimeraTimingGapUS must be 0..5000", lineNo+1)
				}
				out.Interface.TimingGapUS = uint32(n)
			case "chimerapathintelligence", "chimerabulkheadroom", "chimeralivingpolicy":
				b, err := strconv.ParseBool(value)
				if err != nil {
					return out, fmt.Errorf("line %d: invalid %s", lineNo+1, key)
				}
				switch key {
				case "chimerapathintelligence":
					out.Interface.ChimeraPathIntelligence = b
				case "chimerabulkheadroom":
					out.Interface.ChimeraBulkHeadroom = b
				case "chimeralivingpolicy":
					out.Interface.ChimeraLivingPolicy = b
				}
			case "chimerashapingprofile":
				p, ok := shapingProfiles[strings.ToLower(strings.TrimSpace(value))]
				if !ok {
					return out, fmt.Errorf("line %d: ChimeraShapingProfile must be legacy, balanced, performance or diversity", lineNo+1)
				}
				out.Interface.ChimeraShapingProfile = p
			case "chimeraoutermtu", "chimeratimingminsleepus", "chimeratimingspinus", "chimeraevolutionseconds":
				n, err := strconv.ParseUint(value, 10, 32)
				if err != nil {
					return out, fmt.Errorf("line %d: invalid %s", lineNo+1, key)
				}
				switch key {
				case "chimeraoutermtu":
					out.Interface.ChimeraOuterMTU = uint32(n)
				case "chimeratimingminsleepus":
					out.Interface.TimingMinSleepUS = uint32(n)
				case "chimeratimingspinus":
					out.Interface.TimingPrecisionSpinUS = uint32(n)
				case "chimeraevolutionseconds":
					out.Interface.ChimeraEvolutionSeconds = uint32(n)
				}
			case "chimeramobilitymode":
				out.Interface.MobilityMode = strings.ToLower(strings.TrimSpace(value))
			case "chimerahopinterval":
				n, err := strconv.ParseUint(value, 10, 32)
				if err != nil || n > 3600 {
					return out, fmt.Errorf("line %d: ChimeraHopInterval must be 0..3600 seconds", lineNo+1)
				}
				out.Interface.MobilityIntervalSeconds = uint32(n)
			case "chimeraautopilot", "autopilotservername", "autopilotca", "autopilotcert", "autopilotkey", "autopilotclientpins", "autopilotquic", "autopilothttp3", "autopilottls", "autopilotsite", "autopilotsitekey", "autopilotsitedir", "autopilottunnels":
				if err := setAutopilot(&out.Interface.Autopilot, key, value); err != nil {
					return out, fmt.Errorf("line %d: %w", lineNo+1, err)
				}
			case "chimeracarrier", "carrierrole", "carrierlisten", "carrierremote", "carriertarget", "carriercert", "carrierkey", "carrierca", "carrierservername", "carrierpeerpin", "carrierpaths", "carrierrelayports", "carrierpadding":
				setCarrier(&out.Interface.Carrier, key, value)
			case "preup", "postup", "predown", "postdown":
				return out, fmt.Errorf("line %d: shell hooks are deliberately unsupported", lineNo+1)
			default:
				uapiKey, ok := awgInterfaceKeys[key]
				if !ok {
					return out, fmt.Errorf("line %d: unsupported interface key %q", lineNo+1, key)
				}
				if err := validateAWGValue(uapiKey, value); err != nil {
					return out, fmt.Errorf("line %d: invalid %s: %w", lineNo+1, key, err)
				}
				out.Interface.AWG[uapiKey] = value
			}
			continue
		}

		if currentPeer == nil {
			return out, fmt.Errorf("line %d: peer setting outside [Peer]", lineNo+1)
		}
		repeatable := key == "allowedips"
		if seenPeer[key] && !repeatable {
			return out, fmt.Errorf("line %d: duplicate peer key %q", lineNo+1, key)
		}
		seenPeer[key] = true
		switch key {
		case "publickey":
			var err error
			currentPeer.PublicKey, err = decodeKey(value)
			if err != nil {
				return out, fmt.Errorf("line %d: invalid PublicKey: %w", lineNo+1, err)
			}
		case "presharedkey":
			var err error
			currentPeer.PresharedKey, err = decodeKey(value)
			if err != nil {
				return out, fmt.Errorf("line %d: invalid PresharedKey: %w", lineNo+1, err)
			}
		case "endpoint":
			host, port, err := net.SplitHostPort(value)
			if err != nil || strings.TrimSpace(host) == "" {
				return out, fmt.Errorf("line %d: invalid Endpoint: use host:port or [ipv6]:port", lineNo+1)
			}
			p, err := strconv.Atoi(port)
			if err != nil || p < 1 || p > 65535 {
				return out, fmt.Errorf("line %d: invalid Endpoint port", lineNo+1)
			}
			currentPeer.Endpoint = net.JoinHostPort(host, strconv.Itoa(p))
			// The legacy wire translator has a 64 KiB field-line limit.
			// Enforce it before returning the typed model too; no widening of admission.
			if len(currentPeer.Endpoint)+len("endpoint=\n") > 64<<10 {
				return out, fmt.Errorf("line %d: Endpoint exceeds compatibility size limit", lineNo+1)
			}
		case "allowedips":
			for _, item := range splitList(value) {
				totalAllowedPrefixes++
				if totalAllowedPrefixes > MaxAllowedPrefixes {
					return out, fmt.Errorf("line %d: maximum of %d AllowedIPs prefixes exceeded", lineNo+1, MaxAllowedPrefixes)
				}
				p, err := netip.ParsePrefix(item)
				if err != nil {
					return out, fmt.Errorf("line %d: invalid AllowedIPs prefix %q: %w", lineNo+1, item, err)
				}
				// Default and half-default prefixes select full tunnel; they are
				// routed by the full-tunnel owner, never the main table.
				if p.Addr().Is4In6() {
					return out, fmt.Errorf("line %d: IPv4-mapped IPv6 AllowedIPs are not supported", lineNo+1)
				}
				currentPeer.AllowedIPs = append(currentPeer.AllowedIPs, p.Masked())
			}
		case "endpointpool":
			items := splitList(value)
			if len(items) == 0 || len(items) > MaxEndpointPool {
				return out, fmt.Errorf("line %d: EndpointPool must list 1..%d endpoints", lineNo+1, MaxEndpointPool)
			}
			for _, item := range items {
				ap, err := netip.ParseAddrPort(item)
				if err != nil || ap.Port() == 0 || !ap.Addr().IsGlobalUnicast() || ap.Addr().Is4In6() || ap.Addr().Zone() != "" {
					return out, fmt.Errorf("line %d: EndpointPool entries must be unicast IP:port literals", lineNo+1)
				}
				if !slices.Contains(currentPeer.EndpointPool, ap.String()) {
					currentPeer.EndpointPool = append(currentPeer.EndpointPool, ap.String())
				}
			}
		case "persistentkeepalive":
			if strings.EqualFold(value, "off") {
				currentPeer.PersistentKeepalive = 0
				continue
			}
			n, err := strconv.ParseUint(value, 10, 16)
			if err != nil {
				return out, fmt.Errorf("line %d: invalid PersistentKeepalive: %w", lineNo+1, err)
			}
			currentPeer.PersistentKeepalive = uint16(n)
		default:
			return out, fmt.Errorf("line %d: unsupported peer key %q", lineNo+1, key)
		}
	}

	// Everything on by default: a profile that names no Chimera engine at all
	// gets the complete runtime, exactly as ChimeraAllRuntime = true. Naming
	// any engine (or ChimeraAllRuntime = false) keeps the profile explicit.
	if !allRuntime && !seenInterface["chimeraallruntime"] {
		explicit := false
		for _, k := range engineKeys {
			if seenInterface[k] {
				explicit = true
				break
			}
		}
		allRuntime = !explicit
	}
	if allRuntime {
		if !seenInterface["chimeramaxpadding"] && out.Interface.ChimeraMaxPadding == 0 {
			out.Interface.ChimeraMaxPadding = DefaultMaxPadding
		}
		if !seenInterface["chimerahourlybudget"] && out.Interface.ChimeraHourlyBudget == 0 {
			out.Interface.ChimeraHourlyBudget = DefaultHourlyBudget
		}
		for _, feature := range []struct {
			key     string
			enabled *bool
		}{
			{"chimeramorph", &out.Interface.ChimeraMorph},
			{"chimeragenome", &out.Interface.ChimeraGenome},
			{"chimeraevolution", &out.Interface.ChimeraEvolution},
			{"chimeraobserver", &out.Interface.ChimeraObserver},
			{"chimerasurvival", &out.Interface.ChimeraSurvival},
			{"chimeramemory", &out.Interface.ChimeraMemory},
			{"chimeramobility", &out.Interface.ChimeraMobility},
			{"chimeratransportcontrol", &out.Interface.ChimeraTransportControl},
			{"chimerasafety", &out.Interface.ChimeraSafety},
			{"chimeratiming", &out.Interface.ChimeraTiming},
		} {
			if seenInterface[feature.key] && !*feature.enabled {
				return out, fmt.Errorf("ChimeraAllRuntime conflicts with explicitly disabled %s", feature.key)
			}
			*feature.enabled = true
		}
		if !seenInterface["chimeratimingjitterus"] {
			out.Interface.TimingJitterUS = 100
		}
		if !seenInterface["chimeratiminggapus"] {
			out.Interface.TimingGapUS = 250
		}
		// ChimeraAllRuntime also enables the protective path-MTU learning
		// and feedback-bounded balanced shaping, unless set explicitly.
		if !seenInterface["chimerapathintelligence"] {
			out.Interface.ChimeraPathIntelligence = true
		}
		if !seenInterface["chimeralivingpolicy"] {
			out.Interface.ChimeraLivingPolicy = true
		}
		if !seenInterface["chimerashapingprofile"] {
			out.Interface.ChimeraShapingProfile = shapingProfiles["balanced"]
		}
		// Mobility is on as well: a peer that lists spare endpoints gets
		// handshake-confirmed failover between them unless a mode is named.
		// With a single endpoint there is nothing to move to, so mobility
		// stays on standby.
		if !seenInterface["chimeramobilitymode"] && (out.Interface.Carrier.Mode == "" || out.Interface.Carrier.Mode == "direct") {
			for _, peer := range out.Peers {
				if len(peer.EndpointPool) > 0 {
					out.Interface.MobilityMode = "failover"
					break
				}
			}
		}
		if out.Interface.ChimeraMaxPadding == 0 || out.Interface.ChimeraHourlyBudget == 0 {
			return out, fmt.Errorf("ChimeraAllRuntime requires a nonzero padding cap and hourly budget")
		}
	}
	// ChimeraTiming with neither jitter nor gap set planned zero delays and
	// silently paced nothing. Unset values take the ChimeraAllRuntime defaults;
	// explicit zeros are kept.
	if out.Interface.ChimeraTiming && !seenInterface["chimeratimingjitterus"] && !seenInterface["chimeratiminggapus"] {
		out.Interface.TimingJitterUS, out.Interface.TimingGapUS = 100, 250
	}
	// The Genome token bucket defaults to one minute of the hourly budget as
	// its burst and an even spread over the hour as its refill.
	if !seenInterface["chimeratokencapacity"] {
		out.Interface.ChimeraTokenCapacity = min(out.Interface.ChimeraHourlyBudget/60, MaxTokenCapacity)
	}
	if !seenInterface["chimeratokenrate"] {
		out.Interface.ChimeraTokenRate = min((out.Interface.ChimeraHourlyBudget+3599)/3600, MaxTokenRate)
	}
	if out.Interface.ChimeraTokenCapacity != 0 && out.Interface.ChimeraTokenRate == 0 {
		return out, fmt.Errorf("ChimeraTokenRate must be nonzero while ChimeraTokenCapacity is set")
	}
	if err := out.Interface.ValidateFeatureDependencies(); err != nil {
		return out, err
	}
	if err := validateEndpointPools(out); err != nil {
		return out, err
	}
	if err := ValidateAutopilot(out); err != nil {
		return out, err
	}

	if err := ValidateAWGObfuscation(out.Interface.AWG); err != nil {
		return out, err
	}
	if err := ValidateAWGPaddingBounds(out.Interface.AWG, out.Interface.MTU); err != nil {
		return out, err
	}
	if !interfaceSeen {
		return out, fmt.Errorf("missing [Interface] section")
	}
	if out.Interface.PrivateKey == "" {
		return out, fmt.Errorf("missing or invalid Interface PrivateKey")
	}
	if len(out.Interface.Addresses) == 0 {
		return out, fmt.Errorf("at least one Interface Address is required")
	}
	if len(out.Peers) == 0 {
		return out, fmt.Errorf("at least one [Peer] section is required")
	}
	index, err := (core.Config{Interface: out.Interface.InterfaceConfig, Peers: out.Peers}).ValidatePeerIdentities()
	if err != nil {
		return out, err
	}
	out.peerByKey = index

	if err := ValidateCarrierMode(out, true); err != nil {
		return out, err
	}
	if err := validatePQ(out); err != nil {
		return out, err
	}
	// Ordinary direct application profiles predating the observation flags
	// receive local-only health defaults. Explicit choices are never changed.
	// Leave managed carriers and backend extensions alone; AmneziaWG
	// obfuscation does not count. No peer, route, cryptographic or on-wire
	// settings are modified.
	i := &out.Interface
	if localDefaults && i.AutoRoutes && i.FwMark == 0 && len(i.DNS) == 0 && (i.Carrier.Mode == "" || i.Carrier.Mode == "direct") && !HasBackendExtensions(i.AWG) && !i.ChimeraMorph && !i.ChimeraGenome && !i.ChimeraTiming && !i.ChimeraEvolution && !i.ChimeraTransportControl && !i.ChimeraSafety {
		if !seenInterface["chimeraobserver"] {
			i.ChimeraObserver = true
		}
		if i.ChimeraObserver {
			if !seenInterface["chimerasurvival"] {
				i.ChimeraSurvival = true
			}
			if !seenInterface["chimeramemory"] {
				i.ChimeraMemory = true
			}
		}
		if !seenInterface["chimeramobility"] {
			i.ChimeraMobility = true
		}
	}

	return out, nil
}

var awgInterfaceKeys = map[string]string{
	"jc": "jc", "jmin": "jmin", "jmax": "jmax",
	"s1": "s1", "s2": "s2", "s3": "s3", "s4": "s4",
	"h1": "h1", "h2": "h2", "h3": "h3", "h4": "h4",
	"i1": "i1", "i2": "i2", "i3": "i3", "i4": "i4", "i5": "i5",
	"headerprotectionkey":    "header_protection_key",
	"contentpaddingaddition": "content_padding_addition",
	"rekeyaftertime":         "rekey_after_time",
	"rekeytimeout":           "rekey_timeout",
	"rejectaftertime":        "reject_after_time",
	"keepalivetimeout":       "keepalive_timeout",
	"maxhandshakeattempts":   "max_handshake_attempts",
	"randomtrailers":         "random_trailers",
	"disablecookies":         "disable_cookies",
}

func validateAWGValue(key, value string) error {
	switch key {
	case "jc", "jmin", "jmax":
		_, err := strconv.ParseUint(value, 10, 32)
		return err
	case "s1", "s2", "s3", "s4":
		_, err := strconv.ParseUint(value, 10, 16)
		return err
	case "i1", "i2", "i3", "i4", "i5":
		return validateObfChain(value)
	case "header_protection_key":
		raw, err := hex.DecodeString(value)
		if err != nil {
			return err
		}
		if len(raw) != 32 {
			return fmt.Errorf("header protection key must be 32 bytes")
		}
		return nil
	case "random_trailers", "disable_cookies":
		_, err := strconv.ParseBool(value)
		return err
	default:
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("value cannot be empty")
		}
		return nil
	}
}

// obfChainTags are the tags the backend accepts in an I1-I5 packet chain,
// written as a sequence such as "<b 0x1234><r 16>".
var obfChainTags = map[string]bool{"b": true, "t": true, "r": true, "rc": true, "rd": true, "d": true, "ds": true, "dz": true}

// validateObfChain checks the chain's shape; the backend checks each value.
func validateObfChain(value string) error {
	rest := strings.TrimSpace(value)
	if rest == "" {
		return fmt.Errorf("packet chain cannot be empty")
	}
	for rest != "" {
		if rest[0] != '<' {
			return fmt.Errorf("packet chain must be a sequence of <tag value> items")
		}
		end := strings.IndexByte(rest, '>')
		if end < 0 {
			return fmt.Errorf("packet chain is missing a closing >")
		}
		fields := strings.Fields(rest[1:end])
		if len(fields) == 0 || len(fields) > 2 || !obfChainTags[fields[0]] {
			return fmt.Errorf("unknown packet chain item <%s>", rest[1:end])
		}
		rest = strings.TrimSpace(rest[end+1:])
	}
	return nil
}

func decodeKey(value string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(raw) != 32 {
		return "", fmt.Errorf("expected a 32-byte base64 key")
	}
	return hex.EncodeToString(raw), nil
}

// Keep empty entries so each field's existing parser reports malformed lists
// rather than silently dropping the user's input.
func splitList(value string) []string {
	parts := strings.Split(value, ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

// PeerByKey returns the exact indexed peer for a parsed profile.
func (c Config) PeerByKey(key string) (PeerConfig, bool) { p, ok := c.peerByKey[key]; return p, ok }

// Model strips backend-specific values and wire commands and returns a detached snapshot.
func (c Config) Model() core.Config {
	return (core.Config{Interface: c.Interface.InterfaceConfig, Peers: c.Peers, BackendExtensions: HasBackendExtensions(c.Interface.AWG)}).Snapshot()
}

// MaxEndpointPool bounds one peer's operator-provisioned mobility pool.
const MaxEndpointPool = 16

// validateEndpointPools ties EndpointPool to ChimeraMobilityMode: a pool needs
// a mode, a mode needs a pool, and each pooled peer needs a literal Endpoint
// (the home endpoint), which is always part of its pool.
func validateEndpointPools(out Config) error {
	pooled := 0
	for i, p := range out.Peers {
		if len(p.EndpointPool) == 0 {
			continue
		}
		pooled++
		if !out.Interface.MobilityActive() {
			return fmt.Errorf("peer %d: EndpointPool requires ChimeraMobilityMode", i+1)
		}
		if _, err := netip.ParseAddrPort(p.Endpoint); err != nil {
			return fmt.Errorf("peer %d: EndpointPool requires a literal IP:port Endpoint", i+1)
		}
	}
	if out.Interface.MobilityActive() && pooled == 0 {
		return fmt.Errorf("ChimeraMobilityMode requires at least one peer with EndpointPool")
	}
	return nil
}

var shapingProfiles = map[string]uint32{"legacy": 0, "0": 0, "balanced": 1, "1": 1, "performance": 2, "2": 2, "diversity": 3, "3": 3}

// Defaults applied when the complete runtime is selected without values.
const (
	DefaultMaxPadding   = 64
	DefaultHourlyBudget = 64 << 20
	// MaxTokenCapacity and MaxTokenRate match the Genome budget's own limits.
	MaxTokenCapacity = 1 << 30
	MaxTokenRate     = 1 << 20
)

// engineKeys are the interface keys that make a profile's engine choice explicit.
var engineKeys = []string{"chimeramorph", "chimeragenome", "chimeraevolution", "chimeraobserver", "chimerasurvival",
	"chimeramemory", "chimeramobility", "chimeratransportcontrol", "chimerasafety", "chimeratiming"}

// validatePQ checks the post-quantum key renewal settings. PQControl is the
// server's in-tunnel address for the exchange: a concrete IPv4 address with a
// port, inside one of the interface's tunnel networks. A client renews the
// preshared key of its one peer, so that peer must already have one.
func validatePQ(out Config) error {
	i := out.Interface
	if !i.ChimeraPQ {
		if i.PQ.Control != "" {
			return fmt.Errorf("PQControl requires ChimeraPQ = true")
		}
		return nil
	}
	control, err := netip.ParseAddrPort(i.PQ.Control)
	if err != nil || !control.Addr().Is4() || control.Port() == 0 || !control.Addr().IsPrivate() {
		return fmt.Errorf("ChimeraPQ = true requires PQControl = <server tunnel IPv4>:<port>")
	}
	inside := false
	for _, a := range i.Addresses {
		if a.Masked().Contains(control.Addr()) {
			inside = true
		}
	}
	if !inside {
		return fmt.Errorf("PQControl must be inside the tunnel network")
	}
	if PQClient(out.Peers) {
		if len(out.Peers) != 1 || out.Peers[0].PresharedKey == "" {
			return fmt.Errorf("ChimeraPQ = true on a client requires one peer with a PresharedKey")
		}
	}
	return nil
}

// PQClient reports whether a profile renews keys as a client: a client
// dials its peer, so the peer has an endpoint; a server's peers do not.
func PQClient(peers []PeerConfig) bool {
	for _, p := range peers {
		if p.Endpoint != "" {
			return true
		}
	}
	return false
}
