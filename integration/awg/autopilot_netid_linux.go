// SPDX-License-Identifier: Apache-2.0

//go:build linux && !android

package awgadapter

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"net"
	"os"
	"strings"
)

// currentNetworkIdentity names the network by its default gateway: the
// gateway address and, when known, the gateway's hardware address.
func currentNetworkIdentity() (gateway, mac string) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return "", ""
	}
	defer f.Close()
	var iface, gw string
	s := bufio.NewScanner(f)
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) < 8 || fields[1] != "00000000" || fields[7] != "00000000" {
			continue
		}
		raw, err := hex.DecodeString(fields[2])
		if err != nil || len(raw) != 4 {
			continue
		}
		ip := make(net.IP, 4)
		binary.LittleEndian.PutUint32(ip, binary.BigEndian.Uint32(raw))
		iface, gw = fields[0], ip.String()
		break
	}
	if gw == "" || gw == "0.0.0.0" {
		// A network can have IPv6 only.
		b, err := os.ReadFile("/proc/net/ipv6_route")
		if err != nil {
			return "", ""
		}
		return ipv6Gateway(string(b)), ""
	}
	if a, err := os.Open("/proc/net/arp"); err == nil {
		sc := bufio.NewScanner(a)
		for sc.Scan() {
			fl := strings.Fields(sc.Text())
			if len(fl) >= 6 && fl[0] == gw && fl[5] == iface && fl[3] != "00:00:00:00:00:00" {
				mac = fl[3]
			}
		}
		_ = a.Close()
	}
	return iface + "/" + gw, mac
}

// ipv6Gateway finds the default router in /proc/net/ipv6_route. The tunnel's own
// default route has none.
func ipv6Gateway(table string) string {
	for _, line := range strings.Split(table, "\n") {
		f := strings.Fields(line)
		if len(f) < 10 || f[0] != strings.Repeat("0", 32) || f[1] != "00" || f[4] == strings.Repeat("0", 32) {
			continue
		}
		raw, err := hex.DecodeString(f[4])
		if err != nil || len(raw) != 16 {
			continue
		}
		return f[9] + "/" + net.IP(raw).String()
	}
	return ""
}

// currentNetworkIdentitySupported reports whether currentNetworkIdentity can
// tell when the device has no network.
const currentNetworkIdentitySupported = true
