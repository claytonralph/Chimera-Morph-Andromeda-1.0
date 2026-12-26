// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	coreprofile "chimera.dev/configengine/profile"
	"chimera.dev/door"
	"github.com/quic-go/quic-go/http3"
)

type doorProfiles struct {
	site, siteKey string
	sitePool      *x509.CertPool
	pin           string
}

func newDoorProfiles(t *testing.T) doorProfiles {
	t.Helper()
	autopilotCredentials(t)
	der, key, err := door.SelfSigned("web-11.example.net", []net.IP{net.IPv4(127, 0, 0, 1), net.IPv4(192, 0, 2, 1)})
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	devDER, _ := base64.StdEncoding.DecodeString(autopilotFixture.cert)
	pin := sha256.Sum256(devDER)
	return doorProfiles{site: base64.StdEncoding.EncodeToString(der), siteKey: base64.StdEncoding.EncodeToString(key), sitePool: pool, pin: hex.EncodeToString(pin[:])}
}

func (d doorProfiles) client(t *testing.T) string {
	p := autopilotClientProfile(t, "AllowedIPs = 10.203.71.1/32", "")
	p = strings.Replace(p, "AutopilotServerName = chimera-test", "AutopilotServerName = 192.0.2.1\nAutopilotSite = "+d.site, 1)
	return p
}

func (d doorProfiles) server(t *testing.T, quic, h3, tlsAddr string) string {
	autopilotCredentials(t)
	s, _ := coreprofile.GenerateKeyPair()
	c, _ := coreprofile.GenerateKeyPair()
	c2, _ := coreprofile.GenerateKeyPair() // servers usually have several devices
	return fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.203.71.1/24
ListenPort = %d
ChimeraAutopilot = on
AutopilotCA = %s
AutopilotCert = %s
AutopilotKey = %s
AutopilotSite = %s
AutopilotSiteKey = %s
AutopilotClientPins = %s
AutopilotQUIC = %s
AutopilotHTTP3 = %s
AutopilotTLS = %s

[Peer]
PublicKey = %s
AllowedIPs = 10.203.71.2/32

[Peer]
PublicKey = %s
AllowedIPs = 10.203.71.3/32
`, s.PrivateKey, freeUDPPort(t), autopilotFixture.ca, autopilotFixture.cert, autopilotFixture.key, d.site, d.siteKey, d.pin+","+strings.Repeat("ab", 32), quic, h3, tlsAddr, c.PublicKey, c2.PublicKey)
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	ports, err := freeLoopbackUDPPorts(1)
	if err != nil {
		t.Fatal(err)
	}
	return int(ports[0])
}

func freeTCPAddr(t *testing.T, ip net.IP) string {
	t.Helper()
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: ip})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func TestAutopilotDoorProfileValidation(t *testing.T) {
	d := newDoorProfiles(t)
	if _, err := ParseConfig(d.client(t)); err != nil {
		t.Fatalf("door client profile: %v", err)
	}
	srv := d.server(t, "127.0.0.1:18443", "127.0.0.1:18444", "127.0.0.1:18444")
	if _, err := ParseConfig(srv); err != nil {
		t.Fatalf("door server profile: %v", err)
	}
	other := newDoorProfiles(t)
	for name, p := range map[string]string{
		"name not on the certificate": strings.Replace(d.client(t), "AutopilotServerName = 192.0.2.1", "AutopilotServerName = 198.51.100.9", 1),
		"website key in a client":     strings.Replace(d.client(t), "[Peer]", "AutopilotSiteKey = "+d.siteKey+"\n\n[Peer]", 1),
		"server without website key":  dropLine(srv, "AutopilotSiteKey"),
		"server with another key":     replaceValue(srv, "AutopilotSiteKey", other.siteKey),
		"relative website folder":     strings.Replace(srv, "[Peer]", "AutopilotSiteDir = site\n\n[Peer]", 1),
		"website key without website": dropLine(srv, "AutopilotSite"),
	} {
		if _, err := ParseConfig(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Each disguised carrier, built from profiles exactly as Autopilot builds
// it: the server is a website to a browser and a tunnel to the device.
func TestAutopilotDoorCarriersEndToEnd(t *testing.T) {
	d := newDoorProfiles(t)
	quicAddr := fmt.Sprintf("127.0.0.1:%d", freeUDPPort(t))
	h3Addr := fmt.Sprintf("127.0.0.1:%d", freeUDPPort(t))
	// The TLS client refuses a loopback server address, as in production.
	ip := localNonLoopbackIPv4(t)
	tlsAddr := freeTCPAddr(t, ip)
	scfg, err := ParseConfig(d.server(t, quicAddr, h3Addr, tlsAddr))
	if err != nil {
		t.Fatal(err)
	}
	sfiles, err := writeAutopilotFiles(scfg.Interface.Autopilot)
	if err != nil {
		t.Fatal(err)
	}
	defer sfiles.remove()
	servers, err := autopilotServerConfigs(scfg, sfiles)
	if err != nil {
		t.Fatal(err)
	}
	for _, sc := range servers {
		if !sc.Interface.Carrier.Door || sc.Interface.Carrier.Cert != sfiles.site {
			t.Fatalf("%s server not disguised: %+v", sc.Interface.Carrier.Mode, sc.Interface.Carrier)
		}
		m, err := startManagedCarrier(sc)
		if err != nil {
			t.Fatalf("%s server: %v", sc.Interface.Carrier.Mode, err)
		}
		t.Cleanup(func() { _ = m.close() })
	}
	time.Sleep(200 * time.Millisecond)

	// A browser sees the same website everywhere, and the TCP side
	// advertises HTTP/3.
	var p http.Protocols
	p.SetHTTP2(true)
	tr := &http.Transport{Protocols: &p, TLSClientConfig: &tls.Config{RootCAs: d.sitePool, ServerName: "127.0.0.1"}}
	defer tr.CloseIdleConnections()
	r, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get("https://" + tlsAddr + "/")
	if err != nil {
		t.Fatal(err)
	}
	tcpPage, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if r.StatusCode != 200 || r.ProtoMajor != 2 || !strings.HasPrefix(r.Header.Get("Alt-Svc"), `h3=":`) {
		t.Fatalf("TCP website: %d %s %v", r.StatusCode, r.Proto, r.Header)
	}
	for _, addr := range []string{h3Addr, quicAddr} {
		h3 := &http3.Transport{TLSClientConfig: &tls.Config{RootCAs: d.sitePool, ServerName: "127.0.0.1"}}
		r, err := (&http.Client{Transport: h3, Timeout: 5 * time.Second}).Get("https://" + addr + "/")
		if err != nil {
			t.Fatalf("%s: %v", addr, err)
		}
		page, _ := io.ReadAll(r.Body)
		r.Body.Close()
		h3.Close()
		if r.StatusCode != 200 || string(page) != string(tcpPage) {
			t.Fatalf("%s: HTTP/3 website %d differs from the TCP one", addr, r.StatusCode)
		}
	}

	ccfg, err := ParseConfig(d.client(t))
	if err != nil {
		t.Fatal(err)
	}
	ccfg.Interface.Autopilot.QUIC, ccfg.Interface.Autopilot.HTTP3, ccfg.Interface.Autopilot.TLS = quicAddr, h3Addr, tlsAddr
	ccfg.Interface.Autopilot.ServerName = "127.0.0.1"
	ccfg.Peers[0].Endpoint = fmt.Sprintf("127.0.0.1:%d", scfg.Interface.ListenPort)
	cfiles, err := writeAutopilotFiles(ccfg.Interface.Autopilot)
	if err != nil {
		t.Fatal(err)
	}
	defer cfiles.remove()
	for _, rung := range []string{"quic", "http3", "tls"} {
		rc, err := autopilotClientRungConfig(ccfg, rung, cfiles, uint16(freeUDPPort(t)), netip.Addr{})
		if err != nil {
			t.Fatalf("%s: %v", rung, err)
		}
		if !rc.Interface.Carrier.Door || rc.Interface.Carrier.CA != cfiles.site {
			t.Fatalf("%s client not disguised", rung)
		}
		m, err := startManagedCarrierWithPolicy(rc, nil, true, func(string) error { return nil })
		if err != nil {
			t.Fatalf("%s client: %v", rung, err)
		}
		waitFor(t, 15*time.Second, rung+" device admitted", func() bool {
			st := m.status()
			return st.Running && !st.Connecting && st.LastError == ""
		})
		_ = m.close()
	}
}

// Another program on one of the ports costs the server that transport only.
func TestAutopilotServerKeepsItsOtherTransports(t *testing.T) {
	tries, wait := busyPortTries, busyPortWait
	busyPortTries, busyPortWait = 2, time.Millisecond
	defer func() { busyPortTries, busyPortWait = tries, wait }()
	taken, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	cfg, err := ParseConfig(newDoorProfiles(t).server(t, fmt.Sprintf("127.0.0.1:%d", freeUDPPort(t)), fmt.Sprintf("127.0.0.1:%d", freeUDPPort(t)), taken.Addr().String()))
	if err != nil {
		t.Fatal(err)
	}
	m := NewManager(func(string, string) {})
	if err := m.startAutopilotServer(cfg); err != nil {
		t.Fatal(err)
	}
	defer func() {
		for _, c := range m.autopilotServers {
			_ = c.close()
		}
		m.autopilotServerFiles.remove()
	}()
	if len(m.autopilotServers) != 2 {
		t.Fatalf("%d of 2 transports left", len(m.autopilotServers))
	}
}
