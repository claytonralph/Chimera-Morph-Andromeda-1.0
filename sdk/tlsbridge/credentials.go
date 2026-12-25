// SPDX-License-Identifier: Apache-2.0

package tlsbridge

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"runtime"

	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/winsecret"
)

const maxCredentialBytes = 4 << 20

// LoadCredentials validates the actual opened descriptors. Operator-controlled
// parent directories and trust files are prerequisites. Secret symlinks may
// resolve to secure regular files; no pathname is reopened after validation.
func LoadCredentials(certPath, keyPath, caPath string) (tls.Certificate, *x509.CertPool, error) {
	key, err := readCredential(keyPath, true)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	defer clear(key)
	cert, err := readCredential(certPath, false)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	if err := validateLocalCredentialPEM(cert, key); err != nil {
		return tls.Certificate{}, nil, err
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return tls.Certificate{}, nil, errors.New("tlsbridge: invalid certificate or key pair")
	}
	ca, err := readCredential(caPath, false)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	roots, err := parseExplicitTrustBundle(ca)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	return pair, roots, nil
}
func readCredential(path string, secret bool) ([]byte, error) {
	if path == "" {
		return nil, errors.New("tlsbridge: credential path required")
	}
	f, err := openCredential(path)
	if err != nil {
		return nil, errors.New("tlsbridge: credential open failed")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxCredentialBytes {
		return nil, errors.New("tlsbridge: credential must be a bounded regular file")
	}
	if secret {
		if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
			return nil, errors.New("tlsbridge: private key must have owner-only permissions")
		}
		if err := winsecret.VerifyOpenedFile(f); err != nil {
			return nil, errors.New("tlsbridge: private key ACL rejected")
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, maxCredentialBytes+1))
	if err != nil || len(data) > maxCredentialBytes {
		clear(data)
		return nil, errors.New("tlsbridge: credential read failed or exceeded limit")
	}
	after, err := f.Stat()
	if err != nil || !after.Mode().IsRegular() || after.Size() != info.Size() ||
		after.Size() != int64(len(data)) || after.Mode() != info.Mode() ||
		!after.ModTime().Equal(info.ModTime()) {
		clear(data)
		return nil, errors.New("tlsbridge: credential changed during read")
	}
	if secret {
		if err := winsecret.VerifyOpenedFile(f); err != nil {
			clear(data)
			return nil, errors.New("tlsbridge: private key ACL changed")
		}
	}
	return data, nil
}

// Require the whole supplied trust bundle to be valid. AppendCertsFromPEM
// alone reports success if any certificate parses, even when another
// entry is malformed. Do not silently accept partial or leaf-only trust.
func parseExplicitTrustBundle(data []byte) (*x509.CertPool, error) {
	fail := func() (*x509.CertPool, error) { return nil, errors.New("tlsbridge: invalid explicit CA bundle") }
	if len(data) == 0 || len(data) > maxCredentialBytes {
		return fail()
	}
	pool := x509.NewCertPool()
	seen := map[string]bool{}
	count := 0
	for {
		data = bytes.TrimSpace(data)
		if len(data) == 0 {
			break
		}
		if !bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) {
			return fail()
		}
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return fail()
		}
		// pem.Decode may skip malformed leading blocks; compare the number
		// of begin markers consumed to exclude such partial acceptance.
		consumed := data[:len(data)-len(rest)]
		if bytes.Count(consumed, []byte("-----BEGIN ")) != 1 {
			return fail()
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.BasicConstraintsValid || !cert.IsCA ||
			(cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageCertSign == 0) {
			return fail()
		}
		if seen[string(cert.Raw)] || count >= 256 {
			return fail()
		}
		seen[string(cert.Raw)] = true
		pool.AddCert(cert)
		count++
		data = rest
	}
	if count == 0 {
		return fail()
	}
	return pool, nil
}
