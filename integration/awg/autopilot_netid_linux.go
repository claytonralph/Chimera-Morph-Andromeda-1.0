// SPDX-License-Identifier: Apache-2.0

//go:build linux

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
		return "", ""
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

// currentNetworkIdentitySupported reports whether currentNetworkIdentity can
// tell when the device has no network.
const currentNetworkIdentitySupported = true
