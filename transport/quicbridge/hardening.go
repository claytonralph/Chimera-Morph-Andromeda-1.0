// SPDX-License-Identifier: Apache-2.0

package quicbridge

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"syscall"
)

// parsePins enforces an explicit, bounded allowlist. A comma-separated list
// supports staged certificate rotation without accepting the entire CA.
// MaxClientPins bounds the explicit client certificate pins one server
// admits (one per enrolled device, plus room for rotation).
const MaxClientPins = 64

func parsePins(raw string) ([][sha256.Size]byte, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("explicit client leaf certificate pin required")
	}
	fields := strings.Split(raw, ",")
	if len(fields) > MaxClientPins {
		return nil, fmt.Errorf("at most %d client certificate pins allowed", MaxClientPins)
	}
	pins := make([][sha256.Size]byte, 0, len(fields))
	for _, field := range fields {
		field = strings.TrimSpace(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(field)), "sha256:"))
		digest, err := hex.DecodeString(field)
		if err != nil || len(digest) != sha256.Size {
			return nil, fmt.Errorf("invalid 64-character SHA-256 certificate pin")
		}
		var pin [sha256.Size]byte
		copy(pin[:], digest)
		for _, prev := range pins {
			if subtle.ConstantTimeCompare(pin[:], prev[:]) == 1 {
				return nil, errors.New("duplicate certificate pin")
			}
		}
		pins = append(pins, pin)
	}
	return pins, nil
}

func permittedCertificate(certs []*x509.Certificate, pins [][sha256.Size]byte) bool {
	if len(certs) == 0 || len(pins) == 0 {
		return false
	}
	leaf := sha256.Sum256(certs[0].Raw)
	permitted := 0
	for _, pin := range pins {
		permitted |= subtle.ConstantTimeCompare(leaf[:], pin[:])
	}
	return permitted == 1
}

// Windows UDP I/O commonly wraps WSAECONNREFUSED (10061), not the Unix
// ECONNREFUSED number. errors.Is unwraps net.OpError and syscall.Errno.
func isUDPRefused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.Errno(10061))
}

// This is a conservative comparison used for local sender rebinding; it
// authenticates neither the OS process nor the WireGuard daemon identity.
func sameUDPAddr(a, b *net.UDPAddr) bool {
	return a != nil && b != nil && a.IP.Equal(b.IP) && a.Port == b.Port && a.Zone == b.Zone
}
