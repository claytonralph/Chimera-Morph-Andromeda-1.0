// SPDX-License-Identifier: Apache-2.0

// Original profile adapter compatibility entry points.
package profile

import (
	"chimera.dev/awgadapter/configcompat/profilefields"
	"chimera.dev/awgadapter/configcompat/uapiwire"
	core "chimera.dev/configengine/profile"
	tb "chimera.dev/tlsbridge"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

const MaxConfigBytes = profilefields.MaxConfigBytes
const MaxAllowedPrefixes = profilefields.MaxAllowedPrefixes
const PacketCapacity = profilefields.PacketCapacity
const InitiationSize = profilefields.InitiationSize
const ResponseSize = profilefields.ResponseSize
const CookieSize = profilefields.CookieSize
const TransportSize = profilefields.TransportSize

type InterfaceConfig = profilefields.InterfaceConfig
type PeerConfig = profilefields.PeerConfig
type PQProfile = profilefields.PQProfile
type CarrierConfig = profilefields.CarrierConfig
type AutopilotProfile = profilefields.AutopilotProfile

type Config struct {
	Interface InterfaceConfig
	Peers     []PeerConfig
	UAPI      string
	Lines     []string
	parsed    profilefields.Config
}

func (c Config) fields() profilefields.Config {
	return profilefields.Config{Interface: c.Interface, Peers: c.Peers}
}
func (c Config) Model() core.Config                      { return c.fields().Model() }
func (c Config) PeerByKey(key string) (PeerConfig, bool) { return c.parsed.PeerByKey(key) }
func CarrierAddr(raw string) (netip.AddrPort, error)     { return profilefields.CarrierAddr(raw) }

func ValidateCarrierMode(c Config, allow bool) error {
	return profilefields.ValidateCarrierMode(c.fields(), allow)
}
func ValidateTLSCarrier(c Config, allow bool) ([]tb.Endpoint, error) {
	return profilefields.ValidateTLSCarrier(c.fields(), allow)
}

func ProfileRequestsFullTunnel(c Config) bool { return c.Model().RequestsFullTunnel() }

func ValidateApplicationProfileWithDefaults(input string, observationDefaults bool) (Config, error) {
	cfg, err := ParseConfigWithLocalDefaults(input, observationDefaults)
	if err != nil {
		return Config{}, err
	}
	if err := cfg.Model().ValidateNativeApplication(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// ParseConfigMode parses a profile without applying local defaults.
func ParseConfigMode(input string) (Config, error) {
	return ParseConfigWithLocalDefaults(input, false)
}

func ParseConfigWithLocalDefaults(input string, localDefaults bool) (Config, error) {
	fields, err := profilefields.ParseFields(input, localDefaults)
	out := Config{Interface: fields.Interface, Peers: fields.Peers, parsed: fields}
	if err != nil {
		return out, err
	}
	return compileWire(out)
}

// compileWire is used only by backend compatibility callers, after field validation.
func compileWire(out Config) (Config, error) {
	var lines []string
	lines = append(lines, "replace_peers=true", "private_key="+out.Interface.PrivateKey)
	if out.Interface.ListenPort > 0 {
		lines = append(lines, "listen_port="+strconv.Itoa(int(out.Interface.ListenPort)))
	}
	if out.Interface.FwMark > 0 {
		lines = append(lines, "fwmark="+strconv.FormatUint(uint64(out.Interface.FwMark), 10))
	}
	awgKeys := make([]string, 0, len(out.Interface.AWG))
	for k := range out.Interface.AWG {
		awgKeys = append(awgKeys, k)
	}
	sort.Strings(awgKeys)
	for _, k := range awgKeys {
		lines = append(lines, k+"="+out.Interface.AWG[k])
	}
	for _, p := range out.Peers {
		lines = append(lines, "public_key="+p.PublicKey, "replace_allowed_ips=true")
		if p.PresharedKey != "" {
			lines = append(lines, "preshared_key="+p.PresharedKey)
		}
		if p.Endpoint != "" {
			lines = append(lines, "endpoint="+p.Endpoint)
		}
		if p.PersistentKeepalive > 0 {
			lines = append(lines, "persistent_keepalive_interval="+strconv.Itoa(int(p.PersistentKeepalive)))
		}
		for _, prefix := range p.AllowedIPs {
			lines = append(lines, "allowed_ip="+prefix.String())
		}
	}
	out.UAPI = strings.Join(lines, "\n") + "\n\n"
	backendOnly := map[string]bool{
		"jc": true, "jmin": true, "jmax": true,
		"s1": true, "s2": true, "s3": true, "s4": true,
		"h1": true, "h2": true, "h3": true, "h4": true,
		"i1": true, "i2": true, "i3": true, "i4": true, "i5": true,
		"header_protection_key": true, "content_padding_addition": true,
		"rekey_after_time": true, "rekey_timeout": true, "reject_after_time": true,
		"keepalive_timeout": true, "max_handshake_attempts": true,
		"random_trailers": true, "disable_cookies": true,
	}
	coreLines := make([]string, 0, len(lines))
	for _, line := range lines {
		key, _, _ := strings.Cut(line, "=")
		if !backendOnly[key] {
			coreLines = append(coreLines, line)
		}
	}
	coreUAPI := strings.Join(coreLines, "\n") + "\n\n"
	parsedLines, err := uapiwire.ReadSetLines(strings.NewReader(coreUAPI))
	if err != nil {
		return out, fmt.Errorf("Chimera UAPI framing validation: %w", err)
	}
	plan, err := uapiwire.ParseSetPlan(parsedLines)
	if err != nil {
		return out, fmt.Errorf("Chimera UAPI plan validation: %w", err)
	}
	if err := uapiwire.ValidateEndpointCommitOrdering(plan); err != nil {
		return out, fmt.Errorf("Chimera endpoint ordering: %w", err)
	}
	out.Lines = parsedLines
	return out, nil
}
func ParsePinList(raw string) ([][32]byte, error) { return profilefields.ParsePinList(raw) }
