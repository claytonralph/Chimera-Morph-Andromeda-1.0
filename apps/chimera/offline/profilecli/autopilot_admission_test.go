// SPDX-License-Identifier: Apache-2.0

package profilecli

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"math/big"
	"testing"
	"time"

	coreprofile "chimera.dev/configengine/profile"
)

// The one-button desktop paths (Windows and Linux) must admit the profile
// the setup script writes: full tunnel plus Chimera Autopilot.
func TestDesktopAdmitsAutopilotFullTunnelProfile(t *testing.T) {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now().Add(-time.Hour)
	caT := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"}, NotBefore: now, NotAfter: now.Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caT, caT, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafT := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "device"}, NotBefore: now, NotAfter: now.Add(48 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafT, ca, &leafKey.PublicKey, caKey)
	keyDER, _ := x509.MarshalPKCS8PrivateKey(leafKey)
	c, _ := coreprofile.GenerateKeyPair()
	s, _ := coreprofile.GenerateKeyPair()
	b64 := base64.StdEncoding.EncodeToString
	profile := fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.203.71.2/24
MTU = 1420
ChimeraAllRuntime = true
DNS = 10.203.71.1
ChimeraAutopilot = on
AutopilotServerName = chimera-test
AutopilotCA = %s
AutopilotCert = %s
AutopilotKey = %s
AutopilotQUIC = 198.51.100.7:8443
AutopilotHTTP3 = 198.51.100.7:443
AutopilotTLS = 198.51.100.7:443

[Peer]
PublicKey = %s
Endpoint = 198.51.100.7:51820
EndpointPool = 198.51.100.7:4500,198.51.100.7:3478
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
`, c.PrivateKey, b64(caDER), b64(leafDER), b64(keyDER), s.PublicKey)
	if err := ValidateWindowsOrdinary(profile, false); err != nil {
		t.Fatalf("Windows desktop refused the Autopilot profile: %v", err)
	}
	if err := ValidateLinuxForeground(profile); err != nil {
		t.Fatalf("Linux desktop refused the Autopilot profile: %v", err)
	}
}
