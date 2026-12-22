// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
)

// Parsers for the Windows IP Helper tables (MIB_IPFORWARDTABLE and
// MIB_IPNETTABLE). They are plain byte parsers so they are tested on every
// platform; addresses are stored in network byte order, counts and indexes
// in host (little-endian) order.

const (
	mibForwardRowSize = 14 * 4
	mibNetRowSize     = 24
)

type defaultRoute struct {
	ifIndex uint32
	gateway netip.Addr
	metric  uint32
}

func parseDefaultRoute(table []byte) (defaultRoute, bool) {
	if len(table) < 4 {
		return defaultRoute{}, false
	}
	n := int(binary.LittleEndian.Uint32(table))
	best, found := defaultRoute{}, false
	for i := 0; i < n; i++ {
		off := 4 + i*mibForwardRowSize
		if off+mibForwardRowSize > len(table) {
			break
		}
		row := table[off : off+mibForwardRowSize]
		dest, mask := binary.BigEndian.Uint32(row[0:]), binary.BigEndian.Uint32(row[4:])
		if dest != 0 || mask != 0 {
			continue
		}
		gw := netip.AddrFrom4([4]byte(row[12:16]))
		if gw.IsUnspecified() {
			continue
		}
		r := defaultRoute{ifIndex: binary.LittleEndian.Uint32(row[16:]), gateway: gw, metric: binary.LittleEndian.Uint32(row[36:])}
		if !found || r.metric < best.metric {
			best, found = r, true
		}
	}
	return best, found
}

func parseNeighbourMAC(table []byte, ifIndex uint32, ip netip.Addr) string {
	if len(table) < 4 || !ip.Is4() {
		return ""
	}
	want := ip.As4()
	n := int(binary.LittleEndian.Uint32(table))
	for i := 0; i < n; i++ {
		off := 4 + i*mibNetRowSize
		if off+mibNetRowSize > len(table) {
			break
		}
		row := table[off : off+mibNetRowSize]
		plen := binary.LittleEndian.Uint32(row[4:])
		if binary.LittleEndian.Uint32(row[0:]) != ifIndex || [4]byte(row[16:20]) != want || plen == 0 || plen > 8 {
			continue
		}
		parts := make([]string, plen)
		zero := true
		for j := range parts {
			parts[j] = fmt.Sprintf("%02x", row[8+j])
			zero = zero && row[8+j] == 0
		}
		if zero {
			return ""
		}
		return strings.Join(parts, ":")
	}
	return ""
}
