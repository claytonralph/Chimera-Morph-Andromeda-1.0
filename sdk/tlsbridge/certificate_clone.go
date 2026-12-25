// SPDX-License-Identifier: Apache-2.0

package tlsbridge

import (
	"bytes"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
)

// cloneTLSCertificate takes ownership of mutable public certificate material
// before it enters a long-lived TLS config. The crypto.Signer itself remains
// caller-owned and must be immutable for the lifetime of the session.
func cloneTLSCertificate(in tls.Certificate) (tls.Certificate, error) {
	fail := func() (tls.Certificate, error) {
		return tls.Certificate{}, errors.New("tlsbridge: invalid local certificate material")
	}
	if len(in.Certificate) == 0 || len(in.Certificate) > 16 || in.PrivateKey == nil ||
		len(in.OCSPStaple) > maxCredentialBytes ||
		len(in.SignedCertificateTimestamps) > 64 {
		return fail()
	}
	signer, ok := in.PrivateKey.(crypto.Signer)
	if !ok {
		return fail()
	}
	out := in
	out.Certificate = make([][]byte, len(in.Certificate))
	seen := map[string]bool{}
	var previous, leaf *x509.Certificate
	totalCertBytes := 0
	for i, der := range in.Certificate {
		if len(der) == 0 || len(der) > maxCredentialBytes-totalCertBytes {
			return fail()
		}
		totalCertBytes += len(der)
		owned := bytes.Clone(der)
		parsed, err := x509.ParseCertificate(owned)
		if err != nil || seen[string(parsed.Raw)] {
			return fail()
		}
		if i == 0 && parsed.IsCA {
			return fail()
		}
		if previous != nil && (!bytes.Equal(previous.RawIssuer, parsed.RawSubject) || previous.CheckSignatureFrom(parsed) != nil) {
			return fail()
		}
		seen[string(parsed.Raw)] = true
		out.Certificate[i] = owned
		if i == 0 {
			leaf = parsed
		}
		previous = parsed
	}
	certPublic, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	if err != nil {
		return fail()
	}
	keyPublic, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil || !bytes.Equal(certPublic, keyPublic) {
		return fail()
	}
	out.Leaf = leaf
	out.OCSPStaple = bytes.Clone(in.OCSPStaple)
	out.SignedCertificateTimestamps = make([][]byte, len(in.SignedCertificateTimestamps))
	totalSCTBytes := 0
	for i, v := range in.SignedCertificateTimestamps {
		if len(v) > maxCredentialBytes-totalSCTBytes {
			return fail()
		}
		totalSCTBytes += len(v)
		out.SignedCertificateTimestamps[i] = bytes.Clone(v)
	}
	out.SupportedSignatureAlgorithms = append([]tls.SignatureScheme(nil), in.SupportedSignatureAlgorithms...)
	return out, nil
}
