// SPDX-License-Identifier: Apache-2.0

package profilefields

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"

	core "chimera.dev/configengine/profile"
)

// MaxAutopilotClients bounds the client pins one server admits.
const MaxAutopilotClients = 64

func setAutopilot(a *AutopilotProfile, key, value string) error {
	switch key {
	case "chimeraautopilot":
		switch strings.ToLower(value) {
		case "on", "true", "yes", "1":
			a.Enabled = true
		case "off", "false", "no", "0":
			a.Enabled = false
		default:
			return errors.New("ChimeraAutopilot must be on or off")
		}
	case "autopilotservername":
		a.ServerName = value
	case "autopilotca":
		a.CA = value
	case "autopilotcert":
		a.Cert = value
	case "autopilotkey":
		a.Key = value
	case "autopilotclientpins":
		for _, p := range splitList(value) {
			a.ClientPins = append(a.ClientPins, strings.ToLower(p))
		}
	case "autopilotquic":
		a.QUIC = value
	case "autopilothttp3":
		a.HTTP3 = value
	case "autopilottls":
		a.TLS = value
	case "autopilotsite":
		a.Site = value
	case "autopilotsitekey":
		a.SiteKey = value
	case "autopilotsitedir":
		a.SiteDir = value
	case "autopilottunnels":
		n, err := strconv.Atoi(value)
		if err != nil || n < 1 || n > 3 {
			return errors.New("AutopilotTunnels must be 1, 2 or 3")
		}
		a.Tunnels = n
	}
	return nil
}

// AutopilotProfile is the typed Autopilot section.
type AutopilotProfile = core.AutopilotProfile

// AutopilotServer reports whether the section configures the server side
// (it lists the client certificates it admits).
func AutopilotServer(a AutopilotProfile) bool { return len(a.ClientPins) != 0 }

// DecodeAutopilotCert decodes one inline base64 DER certificate.
func DecodeAutopilotCert(raw string) (*x509.Certificate, error) {
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(raw))
	if err != nil || len(der) == 0 || len(der) > 16<<10 {
		return nil, errors.New("invalid base64 certificate")
	}
	return x509.ParseCertificate(der)
}

// DecodeAutopilotKey decodes one inline base64 PKCS#8 DER private key.
func DecodeAutopilotKey(raw string) (any, error) {
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(raw))
	if err != nil || len(der) == 0 || len(der) > 16<<10 {
		return nil, errors.New("invalid base64 private key")
	}
	defer clear(der)
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, errors.New("invalid PKCS#8 private key")
	}
	switch k.(type) {
	case *ecdsa.PrivateKey, ed25519.PrivateKey:
		return k, nil
	}
	return nil, errors.New("Autopilot keys must be ECDSA or Ed25519")
}

// ValidateAutopilot checks the Autopilot section against the rest of the
// profile. A disabled section must be empty.
func ValidateAutopilot(cfg Config) error {
	a := cfg.Interface.Autopilot
	if !a.Enabled {
		if a.ServerName+a.CA+a.Cert+a.Key+a.QUIC+a.HTTP3+a.TLS+a.Site+a.SiteKey+a.SiteDir != "" || len(a.ClientPins) != 0 {
			return errors.New("Autopilot settings require ChimeraAutopilot = on")
		}
		return nil
	}
	if m := cfg.Interface.Carrier.Mode; m != "" && m != "direct" {
		return errors.New("ChimeraAutopilot chooses carriers itself; remove ChimeraCarrier")
	}
	if a.QUIC+a.HTTP3+a.TLS == "" {
		return errors.New("ChimeraAutopilot needs at least one of AutopilotQUIC, AutopilotHTTP3, AutopilotTLS")
	}
	ca, err := DecodeAutopilotCert(a.CA)
	if err != nil || !ca.IsCA {
		return errors.New("AutopilotCA must be a base64 DER CA certificate")
	}
	leaf, err := DecodeAutopilotCert(a.Cert)
	if err != nil || leaf.IsCA || leaf.CheckSignatureFrom(ca) != nil {
		return errors.New("AutopilotCert must be a base64 DER certificate issued by AutopilotCA")
	}
	if _, err := DecodeAutopilotKey(a.Key); err != nil {
		return fmt.Errorf("AutopilotKey: %w", err)
	}
	if err := validateAutopilotSite(a); err != nil {
		return err
	}
	if limit := cfg.Interface.MTU + 80 + int(cfg.Interface.ChimeraMaxPadding); limit > 4096 {
		return errors.New("tunnel MTU and padding exceed the Autopilot carrier packet ceiling")
	}
	addrs := map[string]netip.AddrPort{}
	for name, raw := range map[string]string{"AutopilotQUIC": a.QUIC, "AutopilotHTTP3": a.HTTP3, "AutopilotTLS": a.TLS} {
		if raw == "" {
			continue
		}
		ap, err := CarrierAddr(raw)
		if err != nil || !ap.Addr().Is4() {
			return fmt.Errorf("%s must be an IPv4 ip:port literal", name)
		}
		addrs[name] = ap
	}
	if q, h := addrs["AutopilotQUIC"], addrs["AutopilotHTTP3"]; q.IsValid() && h.IsValid() && q.Port() == h.Port() {
		return errors.New("AutopilotQUIC and AutopilotHTTP3 need different UDP ports")
	}
	if AutopilotServer(a) {
		if len(a.ClientPins) > MaxAutopilotClients {
			return fmt.Errorf("at most %d Autopilot client pins", MaxAutopilotClients)
		}
		for _, p := range a.ClientPins {
			if b, err := hex.DecodeString(p); err != nil || len(b) != sha256.Size {
				return errors.New("AutopilotClientPins must be 64-character SHA-256 hex pins")
			}
		}
		if a.ServerName != "" {
			return errors.New("AutopilotServerName is client-only")
		}
		if cfg.Interface.ListenPort == 0 {
			return errors.New("an Autopilot server needs a fixed ListenPort")
		}
		for _, name := range []string{"AutopilotQUIC", "AutopilotHTTP3"} {
			if ap := addrs[name]; ap.IsValid() && ap.Port() == cfg.Interface.ListenPort {
				return fmt.Errorf("%s must not use the VPN UDP port", name)
			}
		}
		return nil
	}
	if len(cfg.Peers) != 1 {
		return errors.New("an Autopilot client profile has exactly one peer")
	}
	if a.ServerName == "" {
		return errors.New("Autopilot client requires AutopilotServerName")
	}
	if k := cfg.Peers[0].PersistentKeepalive; k == 0 || k > 30 {
		return errors.New("Autopilot client requires PersistentKeepalive between 1 and 30 seconds (it watches the keepalives)")
	}
	ep, err := netip.ParseAddrPort(cfg.Peers[0].Endpoint)
	if err != nil || !ep.Addr().Is4() {
		return errors.New("Autopilot client requires a literal IPv4 Endpoint")
	}
	for name, ap := range addrs {
		if ap.Addr().IsUnspecified() || ap.Addr().IsLoopback() {
			return fmt.Errorf("%s must be the server's address", name)
		}
		if err := CarrierRemote(cfg, ap.String()); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	return nil
}

// validateAutopilotSite checks the website disguise lines: a website
// certificate on both sides; on the server its matching key and an
// optional absolute folder; on a client a server name the certificate is
// valid for (an IP address means the client sends no server name at all).
func validateAutopilotSite(a AutopilotProfile) error {
	if a.Site == "" {
		if a.SiteKey+a.SiteDir != "" {
			return errors.New("AutopilotSiteKey and AutopilotSiteDir need AutopilotSite")
		}
		return nil
	}
	site, err := DecodeAutopilotCert(a.Site)
	if err != nil || site.IsCA {
		return errors.New("AutopilotSite must be a base64 DER website certificate")
	}
	if AutopilotServer(a) {
		if a.SiteKey == "" {
			return errors.New("an Autopilot server with AutopilotSite needs AutopilotSiteKey")
		}
		der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(a.SiteKey))
		if err != nil || len(der) == 0 || len(der) > 16<<10 {
			return errors.New("AutopilotSiteKey must be a base64 PKCS#8 key")
		}
		defer clear(der)
		k, err := x509.ParsePKCS8PrivateKey(der)
		if err != nil {
			return errors.New("AutopilotSiteKey must be a base64 PKCS#8 key")
		}
		pub, ok := k.(interface{ Public() crypto.PublicKey })
		if !ok {
			return errors.New("AutopilotSiteKey cannot sign")
		}
		want, err1 := x509.MarshalPKIXPublicKey(site.PublicKey)
		got, err2 := x509.MarshalPKIXPublicKey(pub.Public())
		if err1 != nil || err2 != nil || !bytes.Equal(want, got) {
			return errors.New("AutopilotSiteKey does not match AutopilotSite")
		}
		if a.SiteDir != "" && !filepath.IsAbs(a.SiteDir) {
			return errors.New("AutopilotSiteDir must be an absolute path")
		}
		return nil
	}
	if a.SiteKey+a.SiteDir != "" {
		return errors.New("AutopilotSiteKey and AutopilotSiteDir are server-only")
	}
	if a.ServerName == "" || site.VerifyHostname(a.ServerName) != nil {
		return errors.New("AutopilotServerName must be a name or address the website certificate is valid for")
	}
	return nil
}
