// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package tlsbridge

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
)

var errLocalCredentialPEM = errors.New("tlsbridge: ambiguous or malformed local credential PEM")

// nextCredentialPEM consumes exactly one PEM block, refusing ignored leading
// content, nested begin markers and legacy PEM headers. It is an offline
// file-format check; it does not grant any connection or carrier authority.
func nextCredentialPEM(data []byte) (*pem.Block, []byte, error) {
	data = bytes.TrimSpace(data)
	if !bytes.HasPrefix(data, []byte("-----BEGIN ")) {
		return nil, nil, errLocalCredentialPEM
	}
	block, rest := pem.Decode(data)
	if block == nil || len(block.Headers) != 0 ||
		bytes.Count(data[:len(data)-len(rest)], []byte("-----BEGIN ")) != 1 {
		return nil, nil, errLocalCredentialPEM
	}
	return block, bytes.TrimSpace(rest), nil
}

// Require one unencrypted private key and a bounded leaf-first certificate
// chain. Matching the leaf to the key remains the standard library's job.
// Chain trust, hostname, expiry and usage remain subject to TLS verification.
// No certificate or key material is included in errors.
func validateLocalCredentialPEM(cert, key []byte) error {
	if len(cert) == 0 || len(cert) > maxCredentialBytes ||
		len(key) == 0 || len(key) > maxCredentialBytes {
		return errLocalCredentialPEM
	}
	block, rest, err := nextCredentialPEM(key)
	if err != nil {
		return errLocalCredentialPEM
	}
	defer clear(block.Bytes)
	if len(rest) != 0 {
		return errLocalCredentialPEM
	}
	switch block.Type {
	case "PRIVATE KEY":
		_, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		_, err = x509.ParseECPrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		_, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	default:
		return errLocalCredentialPEM
	}
	if err != nil {
		return errLocalCredentialPEM
	}
	seen := map[string]bool{}
	var previous *x509.Certificate
	count := 0
	for len(bytes.TrimSpace(cert)) != 0 {
		b, remaining, err := nextCredentialPEM(cert)
		if err != nil || b.Type != "CERTIFICATE" || count >= 16 {
			return errLocalCredentialPEM
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil || seen[string(c.Raw)] {
			return errLocalCredentialPEM
		}
		if count == 0 && c.IsCA {
			return errLocalCredentialPEM
		}
		if previous != nil && (!bytes.Equal(previous.RawIssuer, c.RawSubject) ||
			previous.CheckSignatureFrom(c) != nil) {
			return errLocalCredentialPEM
		}
		seen[string(c.Raw)] = true
		previous = c
		count++
		cert = remaining
	}
	if count == 0 {
		return errLocalCredentialPEM
	}
	return nil
}
