// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	awgconn "github.com/amnezia-vpn/amneziawg-go/v3/conn"
	awgtun "github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

type quietTun struct{ awgtun.Device }

func (quietTun) File() *os.File        { return nil }
func (quietTun) Name() (string, error) { return "test0", nil }
func (quietTun) BatchSize() int        { return 8 }

func testTunnelInTunnel(mtu int) *tunnelInTunnel {
	return newTunnelInTunnel(quietTun{}, &secondServerPlan{local: netip.MustParseAddr("10.1.0.2"), first: netip.MustParseAddr("10.1.0.1"), firstMTU: mtu,
		endpoints: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.9:443"), netip.MustParseAddrPort("192.0.2.9:444")}}, func() error { return nil })
}

// answer turns a packet around, as the network behind the first server would.
func answer(t *testing.T, p []byte) []byte {
	t.Helper()
	if foldSum(addSum(0, p[:ipv4Header])) != 0xffff {
		t.Fatal("IPv4 checksum")
	}
	r := bytes.Clone(p)
	copy(r[12:16], p[16:20])
	copy(r[16:20], p[12:16])
	if binary.BigEndian.Uint16(p[6:])&0x1fff == 0 {
		copy(r[20:22], p[22:24])
		copy(r[22:24], p[20:22])
	}
	return r
}

func TestPacketsThroughTheFirstTunnel(t *testing.T) {
	n := testTunnelInTunnel(1380)
	defer n.Close()
	b := &hopBind{t: n}
	receive, _, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{1, 148, 1351, 1352, 1353, 1361, 1500, 4000} {
		payload := make([]byte, size)
		for i := range payload {
			payload[i] = byte(rand.Uint32())
		}
		if err := b.Send([][]byte{payload}, nil); err != nil {
			t.Fatal(err)
		}
		var packets [][]byte
		for len(n.out) > 0 {
			bufs, sizes := [][]byte{make([]byte, 2000)}, []int{0}
			if _, err := n.Read(bufs, sizes, 16); err != nil {
				t.Fatal(err)
			}
			if sizes[0] > 1380 {
				t.Fatalf("packet of %d bytes in a tunnel for 1380", sizes[0])
			}
			packets = append(packets, answer(t, bufs[0][16:16+sizes[0]]))
		}
		rand.Shuffle(len(packets), func(i, j int) { packets[i], packets[j] = packets[j], packets[i] })
		if _, err := n.Write(packets, 0); err != nil {
			t.Fatal(err)
		}
		if len(packets) == 1 {
			p := packets[0]
			pseudo := addSum(addSum(uint64(protocolUDP+len(p)-20), p[12:20]), p[20:])
			if foldSum(pseudo) != 0xffff {
				t.Fatal("UDP checksum")
			}
		}
		bufs, sizes, eps := [][]byte{make([]byte, 5000)}, []int{0}, make([]awgconn.Endpoint, 1)
		if _, err := receive[0](bufs, sizes, eps); err != nil || !bytes.Equal(bufs[0][:sizes[0]], payload) {
			t.Fatalf("%d bytes came back as %d, %v", size, sizes[0], err)
		}
	}
	if len(n.parts) != 0 {
		t.Fatal("pieces left over")
	}
}

func TestFirstServerCannotReachTheComputer(t *testing.T) {
	n := testTunnelInTunnel(1380)
	defer n.Close()
	got := 0
	port := n.listen(func(netip.AddrPort, []byte) { got++ })
	other := testTunnelInTunnel(1380)
	defer other.Close()
	_ = other.sendUDP(port, netip.MustParseAddrPort("10.9.9.9:1"), []byte("x"))
	p := <-other.out
	n.receive(p) // for another address
	p = answer(t, p)
	n.receive(p)
	if got != 1 {
		t.Fatalf("%d packets taken, want the one that is for us", got)
	}
	// The bind takes only what its server sends.
	b := &hopBind{t: n}
	if _, _, err := b.Open(0); err != nil {
		t.Fatal(err)
	}
	n.mu.Lock()
	take := n.ports[b.port]
	n.mu.Unlock()
	take(netip.MustParseAddrPort("10.1.0.1:443"), []byte("x"))
	if n.lastHere.Load() != 0 {
		t.Fatal("a stranger's packet counts as the second server's")
	}
	take(n.endpoint(), []byte("x"))
	if n.lastHere.Load() == 0 {
		t.Fatal("the second server's packet was not taken")
	}
}

func TestEchoAndConnectionToTheFirstServer(t *testing.T) {
	n := testTunnelInTunnel(1380)
	results := make(chan autopilotProbeResult, 2)
	n.ping(func(r autopilotProbeResult) { results <- r })
	p := answer(t, <-n.out)
	copy(p[20:28], []byte{0, 0, 0, 0, 0xc4, 0x17, 0, 1})
	n.receive(p)
	if r := <-results; r.lost {
		t.Fatal("answered echo counts as lost")
	}
	n.ping(func(r autopilotProbeResult) { results <- r })
	select {
	case r := <-results:
		if !r.lost {
			t.Fatal("nobody answered")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no result")
	}
	c := n.dialUDP(netip.MustParseAddrPort("10.1.0.1:51831"))
	<-n.out // the second echo
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	n.receive(answer(t, <-n.out))
	buf := make([]byte, 100)
	if k, err := c.Read(buf); err != nil || string(buf[:k]) != "hello" {
		t.Fatal(err)
	}
	go func() { time.Sleep(50 * time.Millisecond); n.Close() }()
	if _, err := c.Read(buf); err == nil {
		t.Fatal("reading goes on after the tunnel closed")
	}
	if _, err := n.Read([][]byte{buf}, []int{0}, 0); err == nil {
		t.Fatal("the tunnel still gives packets")
	}
}

func testFullProfile(key byte, endpoint string) string {
	return "[Interface]\nPrivateKey = " + testKeyOf(200) + "\nAddress = 10.1.0.2/32, fd00::2/128\nDNS = 10.1.0.1\nMTU = 1380\n\n[Peer]\nPublicKey = " + testKeyOf(key) + "\nEndpoint = " + endpoint + "\nAllowedIPs = 0.0.0.0/0, ::/0\n"
}

func testKeyOf(b byte) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32))
}

func TestPlanForTwoServers(t *testing.T) {
	m := NewManager(func(string, string) {})
	read := func(text string) Config {
		cfg, err := m.validateProfile(text)
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	one, two := testFullProfile(1, "192.0.2.1:51820"), testFullProfile(2, "192.0.2.2:51820")
	joined := WithSecondServer(one, two)
	if a, b, err := splitSecondServer(joined); err != nil || strings.TrimSpace(a) != strings.TrimSpace(one) || b != two {
		t.Fatal(err)
	}
	if WithSecondServer(one, "") != one || WithSecondServer(joined, "") == joined {
		t.Fatal("a second server cannot be taken out")
	}
	if _, _, err := splitSecondServer(one + secondServerMark + "!!"); err == nil {
		t.Fatal("damaged second profile accepted")
	}
	read(joined) // the addition does not disturb other readers
	p, err := planSecondServer(read(one), read(two))
	if err != nil {
		t.Fatal(err)
	}
	if mtu := p.system(read(one)).Interface.MTU; mtu != 1320 {
		t.Fatalf("MTU %d", mtu)
	}
	split := func(text string) string {
		return strings.Replace(strings.Replace(text, "DNS = 10.1.0.1\n", "", 1), "0.0.0.0/0, ::/0", "10.1.0.1/32", 1)
	}
	for name, bad := range map[string][2]string{
		"same server":   {one, strings.Replace(one, "192.0.2.1", "192.0.2.3", 1)},
		"split tunnel":  {one, split(two)},
		"split first":   {split(one), two},
		"name":          {one, strings.Replace(two, "192.0.2.2", "vpn.example", 1)},
		"IPv6 endpoint": {one, strings.Replace(two, "192.0.2.2", "[2001:db8::1]", 1)},
	} {
		if _, err := planSecondServer(read(bad[0]), read(bad[1])); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func FuzzPacketsFromTheFirstServer(f *testing.F) {
	n := testTunnelInTunnel(1380)
	n.listen(func(netip.AddrPort, []byte) {})
	_ = n.sendUDP(5, netip.MustParseAddrPort("10.1.0.2:6"), make([]byte, 3000))
	for len(n.out) > 0 {
		f.Add(<-n.out)
	}
	f.Fuzz(func(_ *testing.T, p []byte) { n.receive(p) })
}
