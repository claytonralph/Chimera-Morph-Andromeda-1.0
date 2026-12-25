// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"encoding/binary"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"testing"

	"chimera.dev/winsecret"

	awgconn "github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

type fakeEndpoint struct{ dst string }

func (e fakeEndpoint) ClearSrc()           {}
func (e fakeEndpoint) SrcToString() string { return "" }
func (e fakeEndpoint) DstToString() string { return e.dst }
func (e fakeEndpoint) DstToBytes() []byte  { return nil }
func (e fakeEndpoint) DstIP() netip.Addr   { return netip.MustParseAddrPort(e.dst).Addr() }
func (e fakeEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }

func TestAutopilotBindFollowsActiveTransport(t *testing.T) {
	b := newAutopilotBind(nil)
	server, relay, other := fakeEndpoint{"192.0.2.1:51820"}, fakeEndpoint{"127.0.0.1:40001"}, fakeEndpoint{"127.0.0.1:40002"}
	allows := func(e awgconn.Endpoint) bool { return b.allows(e) }
	if !allows(server) || allows(relay) {
		t.Fatal("direct mode must admit the server and refuse loopback relays")
	}
	b.setCarrier([]string{"127.0.0.1:40001"})
	if allows(server) || !allows(relay) || allows(other) {
		t.Fatal("carrier mode must admit only its relay ports")
	}
	b.setDirect()
	if !allows(server) || allows(relay) {
		t.Fatal("back on direct the relay must be refused again")
	}
	if allows(nil) {
		t.Fatal("nil endpoint")
	}
}

func TestWindowsIPHelperTableParsers(t *testing.T) {
	route := func(dest, mask, gw [4]byte, ifIndex, metric uint32) []byte {
		r := make([]byte, mibForwardRowSize)
		copy(r[0:], dest[:])
		copy(r[4:], mask[:])
		copy(r[12:], gw[:])
		binary.LittleEndian.PutUint32(r[16:], ifIndex)
		binary.LittleEndian.PutUint32(r[36:], metric)
		return r
	}
	table := binary.LittleEndian.AppendUint32(nil, 3)
	table = append(table, route([4]byte{10, 0, 0, 0}, [4]byte{255, 0, 0, 0}, [4]byte{0, 0, 0, 0}, 4, 1)...)
	table = append(table, route([4]byte{}, [4]byte{}, [4]byte{192, 168, 1, 1}, 7, 50)...)
	table = append(table, route([4]byte{}, [4]byte{}, [4]byte{192, 168, 8, 1}, 9, 25)...)
	r, ok := parseDefaultRoute(table)
	if !ok || r.gateway.String() != "192.168.8.1" || r.ifIndex != 9 {
		t.Fatalf("default route %+v %v", r, ok)
	}
	if _, ok := parseDefaultRoute(table[:30]); ok {
		t.Fatal("truncated table")
	}
	neigh := binary.LittleEndian.AppendUint32(nil, 2)
	row := func(ifIndex uint32, mac []byte, ip [4]byte) []byte {
		b := make([]byte, mibNetRowSize)
		binary.LittleEndian.PutUint32(b[0:], ifIndex)
		binary.LittleEndian.PutUint32(b[4:], uint32(len(mac)))
		copy(b[8:], mac)
		copy(b[16:], ip[:])
		return b
	}
	neigh = append(neigh, row(7, []byte{1, 2, 3, 4, 5, 6}, [4]byte{192, 168, 8, 1})...)
	neigh = append(neigh, row(9, []byte{0xaa, 0xbb, 0xcc, 0, 0x11, 0x22}, [4]byte{192, 168, 8, 1})...)
	if got := parseNeighbourMAC(neigh, 9, r.gateway); got != "aa:bb:cc:00:11:22" {
		t.Fatalf("neighbour %q", got)
	}
	if parseNeighbourMAC(neigh, 3, r.gateway) != "" {
		t.Fatal("wrong interface matched")
	}
}

func TestAutopilotClientRungConfigs(t *testing.T) {
	cfg, err := ParseConfig(autopilotClientProfile(t, "AllowedIPs = 0.0.0.0/0", "DNS = 10.203.71.1"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(cfg.Interface.Autopilot.Rungs(), ","); got != "direct,quic,http3,tls" {
		t.Fatalf("rungs %s", got)
	}
	files, err := writeAutopilotFiles(cfg.Interface.Autopilot)
	if err != nil {
		t.Fatal(err)
	}
	defer files.remove()
	for _, f := range []string{files.ca, files.cert, files.key} {
		st, err := os.Stat(f)
		if err != nil || !st.Mode().IsRegular() {
			t.Fatalf("credential %s unavailable: %v", f, err)
		}
		if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
			t.Fatalf("credential %s not owner-only: %v", f, st.Mode())
		}
		// POSIX permission bits do not describe the Windows DACL. Check
		// the opened handle via the same private-file reader as production.
		data, err := winsecret.ReadPrivateFile(f, 64<<10)
		if err != nil || len(data) == 0 {
			t.Fatalf("credential %s not private/readable: %v", f, err)
		}
		clear(data)
	}
	for _, rung := range []string{"quic", "http3", "tls"} {
		rc, err := autopilotClientRungConfig(cfg, rung, files, 40000, netip.Addr{})
		if err != nil {
			t.Fatalf("%s: %v", rung, err)
		}
		c := rc.Interface.Carrier
		if c.Mode != rung || c.Role != "client" || rc.Peers[0].Endpoint != c.Listen || rc.Interface.ListenPort != 40000 {
			t.Fatalf("%s config %+v", rung, c)
		}
		if rung == "tls" && (c.Padding != "on" || len(c.RelayPorts) != 3) {
			t.Fatalf("TLS rung must be padded with a relay pool: %+v", c)
		}
		if rung == "http3" && c.Target != "127.0.0.1:51820" {
			t.Fatalf("HTTP/3 target %q", c.Target)
		}
	}
	if cfg.Peers[0].Endpoint != "192.0.2.1:51820" {
		t.Fatal("rung configs changed the base profile")
	}
	files.remove()
	if _, err := os.Stat(files.dir); !os.IsNotExist(err) {
		t.Fatal("credentials not removed")
	}
}

func TestAutopilotTargetsInKillSwitch(t *testing.T) {
	cfg, err := ParseConfig(autopilotClientProfile(t, "AllowedIPs = 0.0.0.0/0", "DNS = 10.203.71.1"))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, tt := range fullTunnelTargets(cfg) {
		got = append(got, tt.host+":"+tt.port+"/"+tt.protocol)
	}
	want := "192.0.2.1:51820/udp 192.0.2.1:8443/udp 192.0.2.1:443/udp 192.0.2.1:443/tcp"
	if strings.Join(got, " ") != want {
		t.Fatalf("kill switch targets %v, want %s", got, want)
	}
}

func TestAutopilotProfileValidation(t *testing.T) {
	base := autopilotClientProfile(t, "AllowedIPs = 0.0.0.0/0", "DNS = 10.203.71.1")
	for name, mutate := range map[string]func(string) string{
		"no keepalive":   func(s string) string { return strings.Replace(s, "PersistentKeepalive = 25\n", "", 1) },
		"no server name": func(s string) string { return dropLine(s, "AutopilotServerName") },
		"hostname QUIC": func(s string) string {
			return strings.Replace(s, "AutopilotQUIC = 192.0.2.1:8443", "AutopilotQUIC = vpn.example:8443", 1)
		},
		"loopback TLS": func(s string) string {
			return strings.Replace(s, "AutopilotTLS = 192.0.2.1:443", "AutopilotTLS = 127.0.0.1:443", 1)
		},
		"same UDP port": func(s string) string {
			return strings.Replace(s, "AutopilotQUIC = 192.0.2.1:8443", "AutopilotQUIC = 192.0.2.1:443", 1)
		},
		"bad key":          func(s string) string { return replaceValue(s, "AutopilotKey", "bm90IGEga2V5") },
		"cert not from CA": func(s string) string { return replaceValue(s, "AutopilotCert", valueOf(s, "AutopilotCA")) },
		"off with fields":  func(s string) string { return strings.Replace(s, "ChimeraAutopilot = on", "ChimeraAutopilot = off", 1) },
		"with a carrier":   func(s string) string { return strings.Replace(s, "[Peer]", "ChimeraCarrier = quic\n\n[Peer]", 1) },
	} {
		if _, err := ParseConfig(mutate(base)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
