// SPDX-License-Identifier: Apache-2.0

package door

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"regexp"
	"strings"
	"time"
)

var hostLabel = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// ValidHost reports whether name is a usable DNS host name.
func ValidHost(name string) bool {
	if name == "" || len(name) > 253 || net.ParseIP(name) != nil {
		return false
	}
	for _, l := range strings.Split(name, ".") {
		if !hostLabel.MatchString(l) {
			return false
		}
	}
	return true
}

// SiteLifetime matches the ten years of a stock self-signed web server
// certificate.
const SiteLifetime = 10 * 365 * 24 * time.Hour

// SelfSigned makes the website certificate: self-signed RSA-2048, named
// after the machine (or the domain) like the stock certificate a fresh web
// server install generates, valid for the server's IP address as well. It
// returns the DER certificate and its PKCS#8 DER private key.
func SelfSigned(name string, ips []net.IP) (certDER, keyDER []byte, err error) {
	if !ValidHost(name) {
		return nil, nil, errors.New("door: website certificate needs a valid host name")
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 159))
	if err != nil {
		return nil, nil, err
	}
	// A stock certificate is generated at install time; backdate it a little
	// and drop sub-second precision.
	jitter, err := rand.Int(rand.Reader, big.NewInt(int64(36*time.Hour/time.Second)))
	if err != nil {
		return nil, nil, err
	}
	now := time.Now().Add(-time.Duration(jitter.Int64()) * time.Second).Truncate(time.Second).UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: name},
		NotBefore: now, NotAfter: now.Add(SiteLifetime),
		DNSNames: []string{name}, BasicConstraintsValid: true,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, ip := range ips {
		if ip != nil && !ip.IsUnspecified() {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		}
	}
	certDER, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err = x509.MarshalPKCS8PrivateKey(key)
	return certDER, keyDER, err
}
