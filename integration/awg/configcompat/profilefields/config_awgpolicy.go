// SPDX-License-Identifier: Apache-2.0

package profilefields

import (
	"fmt"
	"strconv"
	"strings"

	"chimera.dev/awgadapter/configcompat/awgpolicy"
)

// validateAWGPaddingBounds applies the bounds policy to the Amnezia padding
// fields before any device exists, so an oversized S1..S4 is refused with a
// clear message instead of failing inside the backend (or truncating packets).
func ValidateAWGPaddingBounds(awg map[string]string, mtu int) error {
	value := func(key string) (uint32, error) {
		raw, ok := awg[key]
		if !ok {
			return 0, nil
		}
		v, err := strconv.ParseUint(raw, 10, 16)
		if err != nil {
			return 0, fmt.Errorf("AmneziaWG %s: %w", key, err)
		}
		return uint32(v), nil
	}
	var s [4]uint32
	for i, key := range []string{"s1", "s2", "s3", "s4"} {
		v, err := value(key)
		if err != nil {
			return err
		}
		s[i] = v
	}
	capacity := PacketCapacity
	if err := awgpolicy.ValidateHandshakePaddings(s[0], s[1], s[2], capacity,
		InitiationSize, ResponseSize, CookieSize); err != nil {
		return fmt.Errorf("AmneziaWG handshake padding: %w", err)
	}
	if err := awgpolicy.ValidateS4MTU(s[3], int32(mtu), capacity, TransportSize); err != nil {
		return fmt.Errorf("AmneziaWG transport padding: %w", err)
	}
	return nil
}

// awgObfuscationKeys are the AmneziaWG settings every Chimera profile may
// carry: junk packets sent before each handshake (jc, jmin, jmax), extra
// padding per message type (s1-s4), the header range of each message type
// (h1-h4) and header protection, which masks everything after each message's
// padding with a key the server and its devices share. They change only how
// the tunnel's own packets look on the wire, so they need no wider authority
// than a plain profile. Other AmneziaWG keys (timers, cookies, trailers,
// content padding, I-packets) remain backend extensions that ordinary
// sessions refuse.
var awgObfuscationKeys = map[string]bool{
	"jc": true, "jmin": true, "jmax": true,
	"s1": true, "s2": true, "s3": true, "s4": true,
	"h1": true, "h2": true, "h3": true, "h4": true,
	"header_protection_key": true,
}

const (
	// MaxJunkPackets bounds the junk burst before one handshake.
	MaxJunkPackets = 128
	// MaxJunkSize keeps each junk packet within the IPv6 minimum MTU.
	MaxJunkSize = 1280
	// HeaderProtectionNonce is the padding each message type needs when
	// header protection is on: the backend takes its nonce from it.
	HeaderProtectionNonce = 12
)

// HasBackendExtensions reports AmneziaWG settings outside the obfuscation set.
func HasBackendExtensions(awg map[string]string) bool {
	for key := range awg {
		if !awgObfuscationKeys[key] {
			return true
		}
	}
	return false
}

// HasObfuscation reports whether a profile sets any AmneziaWG obfuscation.
func HasObfuscation(awg map[string]string) bool {
	for key := range awg {
		if awgObfuscationKeys[key] {
			return true
		}
	}
	return false
}

// ValidateAWGObfuscation checks the junk and header settings before any
// device exists. Both ends must use the same header ranges; the backend tells
// message types apart by them, so the four ranges (defaults 1, 2, 3 and 4 for
// unset ones) must not overlap.
func ValidateAWGObfuscation(awg map[string]string) error {
	number := func(key string) (uint64, bool, error) {
		raw, ok := awg[key]
		if !ok {
			return 0, false, nil
		}
		v, err := strconv.ParseUint(raw, 10, 32)
		if err != nil {
			return 0, true, fmt.Errorf("AmneziaWG %s: %w", key, err)
		}
		return v, true, nil
	}
	jc, _, err := number("jc")
	if err != nil {
		return err
	}
	if jc > MaxJunkPackets {
		return fmt.Errorf("AmneziaWG Jc must be at most %d", MaxJunkPackets)
	}
	jmin, _, err := number("jmin")
	if err != nil {
		return err
	}
	jmax, hasJmax, err := number("jmax")
	if err != nil {
		return err
	}
	if jmin > MaxJunkSize || jmax > MaxJunkSize {
		return fmt.Errorf("AmneziaWG junk packets must be at most %d bytes", MaxJunkSize)
	}
	if hasJmax && jmin > jmax {
		return fmt.Errorf("AmneziaWG Jmin cannot exceed Jmax")
	}
	var ranges [4][2]uint64
	for i, key := range []string{"h1", "h2", "h3", "h4"} {
		lo, hi := uint64(i+1), uint64(i+1)
		if raw, ok := awg[key]; ok {
			var err error
			lo, hi, err = parseHeaderRange(raw)
			if err != nil {
				return fmt.Errorf("AmneziaWG %s: %w", strings.ToUpper(key), err)
			}
		}
		ranges[i] = [2]uint64{lo, hi}
	}
	for i := range ranges {
		for j := i + 1; j < len(ranges); j++ {
			if ranges[i][0] <= ranges[j][1] && ranges[j][0] <= ranges[i][1] {
				return fmt.Errorf("AmneziaWG H%d and H%d overlap", i+1, j+1)
			}
		}
	}
	if _, ok := awg["header_protection_key"]; ok {
		for _, key := range []string{"s1", "s2", "s3", "s4"} {
			v, _, err := number(key)
			if err != nil {
				return err
			}
			if v < HeaderProtectionNonce {
				return fmt.Errorf("AmneziaWG header protection needs %s of at least %d", strings.ToUpper(key), HeaderProtectionNonce)
			}
		}
	}
	return nil
}

// parseHeaderRange reads "N" or "LOW-HIGH" with 32-bit unsigned values, the
// format the backend accepts.
func parseHeaderRange(raw string) (uint64, uint64, error) {
	loText, hiText, isRange := strings.Cut(raw, "-")
	lo, err := strconv.ParseUint(loText, 10, 32)
	if err != nil {
		return 0, 0, fmt.Errorf("want a number or LOW-HIGH")
	}
	hi := lo
	if isRange {
		if hi, err = strconv.ParseUint(hiText, 10, 32); err != nil {
			return 0, 0, fmt.Errorf("want a number or LOW-HIGH")
		}
	}
	if hi < lo {
		return 0, 0, fmt.Errorf("range %d-%d runs backwards", lo, hi)
	}
	return lo, hi, nil
}

// Pinned backend compatibility metadata (not a new protocol or licence grant).
// These values are checked against the prepared backend by its adapter.
const (
	InitiationSize = 148
	ResponseSize   = 92
	CookieSize     = 64
	TransportSize  = 32
)
