// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	awgconn "github.com/amnezia-vpn/amneziawg-go/v3/conn"
	awgdevice "github.com/amnezia-vpn/amneziawg-go/v3/device"
	awgtun "github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

// A test-only packet boundary, not a kernel TUN. All encrypted traffic uses
// real sockets and the prepared production backend and carrier implementations.
type loopbackPacketDevice struct {
	outbound, inbound chan []byte
	done              chan struct{}
	events            chan awgtun.Event
	once              sync.Once
}

func newLoopbackPacketDevice() *loopbackPacketDevice {
	return &loopbackPacketDevice{outbound: make(chan []byte), inbound: make(chan []byte, 32), done: make(chan struct{}), events: make(chan awgtun.Event)}
}
func (d *loopbackPacketDevice) File() *os.File              { return nil }
func (d *loopbackPacketDevice) MTU() (int, error)           { return 1420, nil }
func (d *loopbackPacketDevice) Name() (string, error)       { return "lab-memory", nil }
func (d *loopbackPacketDevice) BatchSize() int              { return 1 }
func (d *loopbackPacketDevice) Events() <-chan awgtun.Event { return d.events }
func (d *loopbackPacketDevice) Close() error {
	d.once.Do(func() { close(d.done); close(d.events) })
	return nil
}
func (d *loopbackPacketDevice) Read(b [][]byte, s []int, o int) (int, error) {
	select {
	case <-d.done:
		return 0, os.ErrClosed
	case p := <-d.outbound:
		s[0] = copy(b[0][o:], p)
		return 1, nil
	}
}
func (d *loopbackPacketDevice) Write(b [][]byte, o int) (int, error) {
	n := 0
	for _, p := range b {
		q := bytes.Clone(p[o:])
		select {
		case <-d.done:
			return n, os.ErrClosed
		case d.inbound <- q:
		}
		if runtime.GOOS == "linux" {
			n += len(q)
		} else {
			n++
		}
	}
	return n, nil
}

func labUDPPort(t *testing.T) int {
	t.Helper()
	c, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	p := c.LocalAddr().(*net.UDPAddr).Port
	_ = c.Close()
	return p
}
func labTCPPort(t *testing.T) int {
	t.Helper()
	c, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	p := c.Addr().(*net.TCPAddr).Port
	_ = c.Close()
	return p
}
func labAddr(p int) string { return fmt.Sprintf("127.0.0.1:%d", p) }

type labCertificate struct{ cert, key, pin string }

func labCertificates(t *testing.T) (string, labCertificate, labCertificate) {
	t.Helper()
	dir := t.TempDir()
	now := time.Now()
	caPub, caKey, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Chimera loopback test CA"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, e := x509.CreateCertificate(rand.Reader, ca, ca, caPub, caKey)
	if e != nil {
		t.Fatal(e)
	}
	write := func(name, kind string, der []byte) string {
		p := filepath.Join(dir, name)
		if e := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0600); e != nil {
			t.Fatal(e)
		}
		return p
	}
	caFile := write("ca.pem", "CERTIFICATE", caDER)
	leaf := func(name string, serial int64) labCertificate {
		pub, key, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		cert := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
		der, e := x509.CreateCertificate(rand.Reader, cert, ca, pub, caKey)
		if e != nil {
			t.Fatal(e)
		}
		kd, e := x509.MarshalPKCS8PrivateKey(key)
		if e != nil {
			t.Fatal(e)
		}
		return labCertificate{write(name+".pem", "CERTIFICATE", der), write(name+".key", "PRIVATE KEY", kd), fmt.Sprintf("%x", sha256.Sum256(der))}
	}
	return caFile, leaf("server.test", 2), leaf("client.test", 3)
}

func labDevice(t *testing.T, cfg Config) (*loopbackPacketDevice, *coreTun, *awgdevice.Device) {
	t.Helper()
	return labDeviceWithBind(t, cfg, awgconn.NewDefaultBind())
}

func labDeviceWithBind(t *testing.T, cfg Config, bind awgconn.Bind) (*loopbackPacketDevice, *coreTun, *awgdevice.Device) {
	t.Helper()
	base := newLoopbackPacketDevice()
	core, e := newCoreTun(base, cfg)
	if e != nil {
		t.Fatal(e)
	}
	if cfg.Interface.Carrier.Mode != "" && cfg.Interface.Carrier.Mode != "direct" {
		bind = newCarrierBind(bind, cfg.Interface.Carrier)
	}
	dev := awgdevice.NewDevice(core, bind, awgdevice.NewLogger(awgdevice.LogLevelError, "lab: "))
	t.Cleanup(dev.Close)
	dev.SetChimeraPaddingSelector(core.selectWirePadding)
	dev.SetChimeraEvidenceCallbacks(core.beforeSend, core.observePeerReceive)
	if cfg.Interface.ChimeraMobility {
		dev.SetChimeraEndpointObserver(core.observeEndpoint)
	}
	if cfg.Interface.ChimeraTransportControl {
		dev.SetChimeraTransportCallbacks(core.decideTransportRetry, core.observeTransportHandshake)
	}
	if e := dev.IpcSet(cfg.UAPI); e != nil {
		t.Fatal(e)
	}
	if e := dev.Up(); e != nil {
		t.Fatal(e)
	}
	return base, core, dev
}

func labPacket(src, dst byte, size int) []byte {
	p := make([]byte, size)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(size))
	p[8] = 64
	p[9] = 17
	p[12], p[15] = 10, src
	p[16], p[19] = 10, dst
	binary.BigEndian.PutUint16(p[20:22], 10001)
	binary.BigEndian.PutUint16(p[22:24], 10002)
	binary.BigEndian.PutUint16(p[24:26], uint16(size-20))
	for i := 28; i < size; i++ {
		p[i] = byte(i)
	}
	return p
}

// Match the dedicated endurance profile without optional runtime features.
// The real encrypted UDP path is exercised with memory packet devices, not
// native Windows Wintun or a WAN. Repeated transfers catch one-shot failures.
func TestEnduranceDirectRepeatedExchange(t *testing.T) {
	a, e := GenerateKeyPair()
	if e != nil {
		t.Fatal(e)
	}
	b, e := GenerateKeyPair()
	if e != nil {
		t.Fatal(e)
	}
	port := labUDPPort(t)
	makeCfg := func(k, peer KeyPair, src, dst int, options string) Config {
		c, e := ParseConfig(fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.203.71.%d/24\nMTU = 1420\n%s[Peer]\nPublicKey = %s\nAllowedIPs = 10.203.71.%d/32\n", k.PrivateKey, src, options, peer.PublicKey, dst))
		if e != nil {
			t.Fatal(e)
		}
		return c
	}
	sc := makeCfg(a, b, 1, 2, fmt.Sprintf("ListenPort = %d\n", port))
	// Endpoint and keepalive are peer-level keys.
	cc, e := ParseConfig(fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.203.71.2/24\nMTU = 1420\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.203.71.1/32\nEndpoint = %s\nPersistentKeepalive = 25\n", b.PrivateKey, a.PublicKey, labAddr(port)))
	if e != nil {
		t.Fatal(e)
	}
	if !enduranceDirectClient(cc) {
		t.Fatal("dedicated client not recognized")
	}
	st, _, _ := labDevice(t, sc)
	ct, _, _ := labDevice(t, cc)
	transfer := func(from, to *loopbackPacketDevice, src, dst byte, i int) {
		t.Helper()
		p := labPacket(src, dst, 84)
		p[13] = 203
		p[14] = 71
		p[17] = 203
		p[18] = 71
		p[28] = byte(i)
		select {
		case from.outbound <- p:
		case <-time.After(5 * time.Second):
			t.Fatal("submit timeout", i)
		}
		select {
		case got := <-to.inbound:
			if !bytes.Equal(got, p) {
				t.Fatal("packet mismatch", i)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("delivery timeout", i)
		}
	}
	for i := 0; i < 50; i++ {
		transfer(ct, st, 2, 1, i)
		transfer(st, ct, 1, 2, i)
	}
}

func TestEncryptedLoopbackAllCarriers(t *testing.T) {
	for _, name := range []string{"direct", "quic", "http3", "direct-obfuscated", "quic-obfuscated"} {
		mode, obfuscated := strings.CutSuffix(name, "-obfuscated")
		t.Run(name, func(t *testing.T) {
			a, e := GenerateKeyPair()
			if e != nil {
				t.Fatal(e)
			}
			b, e := GenerateKeyPair()
			if e != nil {
				t.Fatal(e)
			}
			// Reserve distinct ports across the fixture. Socket binding remains the
			// actual availability check, and any conflict fails the test.
			used := map[int]bool{}
			port := func(tcp bool) int {
				for {
					p := 0
					if tcp {
						p = labTCPPort(t)
					} else {
						p = labUDPPort(t)
					}
					if !used[p] {
						used[p] = true
						return p
					}
				}
			}
			serverPort, clientPort := port(false), port(false)
			endpoint := labAddr(serverPort)
			serverOptions, clientOptions := "", ""
			if mode != "direct" {
				ca, s, c := labCertificates(t)
				relayPort, remotePort := port(false), port(false)
				endpoint = labAddr(relayPort)
				serverOptions = fmt.Sprintf("ChimeraCarrier = %s\nCarrierRole = server\nCarrierListen = %s\nCarrierCert = %s\nCarrierKey = %s\nCarrierPeerPin = %s\n", mode, labAddr(remotePort), s.cert, s.key, c.pin)
				clientOptions = fmt.Sprintf("ChimeraCarrier = %s\nCarrierRole = client\nCarrierListen = %s\nCarrierRemote = %s\nCarrierCert = %s\nCarrierKey = %s\n", mode, endpoint, labAddr(remotePort), c.cert, c.key)
				serverOptions += "CarrierCA = " + ca + "\n"
				clientOptions += "CarrierCA = " + ca + "\nCarrierServerName = server.test\n"
				if mode == "http3" {
					clientOptions += "CarrierTarget = " + labAddr(serverPort) + "\n"
				}
			}
			if obfuscated {
				serverOptions += labObfuscation
				clientOptions += labObfuscation
			}
			profile := func(k, peer KeyPair, p int, options, remote string, src, dst int) Config {
				text := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.%d/24\nListenPort = %d\nChimeraAllRuntime = true\n%s[Peer]\nPublicKey = %s\nAllowedIPs = 10.0.0.%d/32\n", k.PrivateKey, src, p, options, peer.PublicKey, dst)
				if remote != "" {
					text += "Endpoint = " + remote + "\n"
				}
				cfg, e := ParseConfig(text)
				if e != nil {
					t.Fatal(e)
				}
				return cfg
			}
			sc := profile(a, b, serverPort, serverOptions, "", 1, 2)
			cc := profile(b, a, clientPort, clientOptions, endpoint, 2, 1)
			st, sw, sd := labDevice(t, sc)
			if mode != "direct" {
				carrier, e := startManagedCarrier(sc)
				if e != nil {
					t.Fatal(e)
				}
				t.Cleanup(func() {
					if err := carrier.close(); err != nil {
						t.Error(err)
					}
				})
			}
			// Managed clients normally start their carrier before device.Up.
			if mode != "direct" {
				carrier, e := startManagedCarrier(cc)
				if e != nil {
					t.Fatal(e)
				}
				t.Cleanup(func() {
					if err := carrier.close(); err != nil {
						t.Error(err)
					}
				})
			}
			wire := &recordingBind{Bind: awgconn.NewDefaultBind()}
			ct, cw, cd := labDeviceWithBind(t, cc, wire)
			transfer := func(from, to *loopbackPacketDevice, packet []byte) {
				t.Helper()
				select {
				case from.outbound <- packet:
				case <-time.After(10 * time.Second):
					t.Fatal("packet submission timed out")
				}
				select {
				case got := <-to.inbound:
					if !bytes.Equal(got, packet) {
						t.Fatalf("packet differs: got %d expected %d bytes", len(got), len(packet))
					}
				case <-time.After(12 * time.Second):
					t.Fatal("encrypted packet delivery timed out")
				}
			}
			transfer(ct, st, labPacket(2, 1, 84))
			transfer(st, ct, labPacket(1, 2, 84))
			transfer(ct, st, labPacket(2, 1, 1420))
			transfer(st, ct, labPacket(1, 2, 1420))
			if obfuscated {
				wire.checkObfuscated(t, 4, 148+77)
			} else {
				wire.checkPlain(t)
			}
			for _, dev := range []*awgdevice.Device{sd, cd} {
				raw, e := dev.IpcGet()
				if e != nil {
					t.Fatal(e)
				}
				s := applyHandshakeStatus(Status{Active: true}, raw, time.Now().Add(-time.Minute), time.Now(), true)
				if !s.Connected || s.RxBytes == 0 || s.TxBytes == 0 {
					t.Fatal("missing authenticated device evidence")
				}
			}
			// coreTun.Write delivers to the device before it increments its
			// counters, so the last delivery can be observed first. Wait
			// briefly instead of sampling once (flaked under -race).
			for _, w := range []*coreTun{sw, cw} {
				evidence := func() bool {
					return w.inboundPackets.Load() >= 2 && w.outboundPackets.Load() >= 2 && w.testMorphPaddingDecisions() > 0 && w.testGenomeDecisions() > 0
				}
				deadline := time.Now().Add(3 * time.Second)
				for !evidence() && time.Now().Before(deadline) {
					time.Sleep(10 * time.Millisecond)
				}
				if !evidence() {
					t.Fatal("missing live Core evidence")
				}
			}
		})
	}
}

// labObfuscation is AmneziaWG obfuscation of the kind setup generates.
const labObfuscation = "Jc = 4\nJmin = 50\nJmax = 600\nS1 = 77\nS2 = 30\nS3 = 41\nS4 = 24\n" +
	"H1 = 100000-199999\nH2 = 300000-399999\nH3 = 500000-599999\nH4 = 700000-4294967295\n" +
	"HeaderProtectionKey = 5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a\n"

// recordingBind records the size and first four bytes of every datagram the
// client's backend sends, so a test can see what the tunnel looks like on
// the wire.
type recordingBind struct {
	awgconn.Bind
	mu   sync.Mutex
	sent []sentDatagram
}

type sentDatagram struct {
	size   int
	header uint32
}

func (b *recordingBind) Send(bufs [][]byte, ep awgconn.Endpoint) error {
	b.mu.Lock()
	for _, p := range bufs {
		d := sentDatagram{size: len(p)}
		if len(p) >= 4 {
			d.header = binary.LittleEndian.Uint32(p[:4])
		}
		b.sent = append(b.sent, d)
	}
	b.mu.Unlock()
	return b.Bind.Send(bufs, ep)
}

func (b *recordingBind) snapshot() []sentDatagram {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]sentDatagram(nil), b.sent...)
}

// checkPlain confirms the recording works: plain WireGuard starts every
// packet with its message type.
func (b *recordingBind) checkPlain(t *testing.T) {
	t.Helper()
	for _, d := range b.snapshot() {
		if d.header >= 1 && d.header <= 4 {
			return
		}
	}
	t.Fatal("no plain WireGuard header recorded; the recording is not seeing the wire")
}

// checkObfuscated requires that no datagram carries a plain WireGuard type
// header, that the padded initiation (initSize bytes) was sent, and that at
// least junk datagrams went out before it.
func (b *recordingBind) checkObfuscated(t *testing.T, junk, initSize int) {
	t.Helper()
	sent := b.snapshot()
	first := -1
	for i, d := range sent {
		if d.header >= 1 && d.header <= 4 {
			t.Fatalf("datagram %d (%d bytes) starts with plain WireGuard type %d", i, d.size, d.header)
		}
		if i < junk {
			continue // random size: by chance it can be any of those below
		}
		if d.size == 148 && first < 0 {
			t.Fatalf("datagram %d has the plain initiation size", i)
		}
		if d.size == 32 {
			t.Fatalf("datagram %d has WireGuard's keepalive size", i)
		}
		if d.size == initSize && first < 0 {
			first = i
		}
	}
	if first < 0 {
		t.Fatalf("no padded %d-byte initiation among %d datagrams", initSize, len(sent))
	}
	if first < junk {
		t.Fatalf("only %d datagrams before the initiation, want at least %d junk", first, junk)
	}
}
