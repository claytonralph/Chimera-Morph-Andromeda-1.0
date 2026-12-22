// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"sort"
	"strconv"
	"strings"
)

// Session-local fingerprint: no raw addresses or interface names are exported.
// This detects local interface changes, not actual internet routing.
func networkFingerprint(key []byte) (string, bool) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return "", false
	}
	var rows []string
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			return "", false
		}
		var parts []string
		for _, addr := range addrs {
			parts = append(parts, addr.String())
		}
		sort.Strings(parts)
		rows = append(rows, strconv.Itoa(iface.Index)+"|"+iface.Name+"|"+iface.Flags.String()+"|"+strconv.Itoa(iface.MTU)+"|"+strings.Join(parts, ","))
	}
	return fingerprintRows(key, rows), true
}
func fingerprintRows(key []byte, rows []string) string {
	sorted := append([]string(nil), rows...)
	sort.Strings(sorted)
	h := hmac.New(sha256.New, key)
	for _, row := range sorted {
		h.Write([]byte(strconv.Itoa(len(row)) + ":" + row))
	}
	return hex.EncodeToString(h.Sum(nil))
}
