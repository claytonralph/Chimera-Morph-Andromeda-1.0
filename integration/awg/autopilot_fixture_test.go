// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"math/big"
	"sync"
	"testing"
	"time"

	coreprofile "chimera.dev/configengine/profile"
)

var autopilotFixture struct {
	once          sync.Once
	ca, cert, key string
	clientPriv    string
	serverPublic  string
}

func autopilotCredentials(t *testing.T) {
	t.Helper()
	autopilotFixture.once.Do(func() {
		caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		now := time.Now().Add(-time.Hour)
		caT := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, NotBefore: now, NotAfter: now.Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		caDER, _ := x509.CreateCertificate(rand.Reader, caT, caT, &caKey.PublicKey, caKey)
		ca, _ := x509.ParseCertificate(caDER)
		leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		leafT := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "device"}, NotBefore: now, NotAfter: now.Add(48 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		leafDER, _ := x509.CreateCertificate(rand.Reader, leafT, ca, &leafKey.PublicKey, caKey)
		keyDER, _ := x509.MarshalPKCS8PrivateKey(leafKey)
		autopilotFixture.ca = base64.StdEncoding.EncodeToString(caDER)
		autopilotFixture.cert = base64.StdEncoding.EncodeToString(leafDER)
		autopilotFixture.key = base64.StdEncoding.EncodeToString(keyDER)
		c, _ := coreprofile.GenerateKeyPair()
		s, _ := coreprofile.GenerateKeyPair()
		autopilotFixture.clientPriv, autopilotFixture.serverPublic = c.PrivateKey, s.PublicKey
	})
	if autopilotFixture.ca == "" {
		t.Fatal("fixture credentials")
	}
}

func autopilotClientProfile(t *testing.T, allowed, dns string) string {
	autopilotCredentials(t)
	f := &autopilotFixture
	return fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.203.71.2/24
MTU = 1420
%s
ChimeraAutopilot = on
AutopilotServerName = chimera-test
AutopilotCA = %s
AutopilotCert = %s
AutopilotKey = %s
AutopilotQUIC = 192.0.2.1:8443
AutopilotHTTP3 = 192.0.2.1:443
AutopilotTLS = 192.0.2.1:443

[Peer]
PublicKey = %s
Endpoint = 192.0.2.1:51820
%s
PersistentKeepalive = 25
`, f.clientPriv, dns, f.ca, f.cert, f.key, f.serverPublic, allowed)
}
