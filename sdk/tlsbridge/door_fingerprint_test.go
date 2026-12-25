// SPDX-License-Identifier: Apache-2.0

package tlsbridge

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"testing"
	"time"
)

// Chrome's published JA4 fingerprint (FoxIO's JA4 spec; Chrome 133 to 144,
// most Chrome traffic of 2025-2026), for a connection to a bare IP address:
// no SNI ("i") and so one extension fewer than with a domain (t13d1516h2).
const chromeJA4ToIP = "t13i1515h2_8daaf6152771_d8a2da3f94cd"

func grease(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

// ja4 computes the JA4 fingerprint of a raw ClientHello handshake message
// body (after the 4-byte handshake header).
func ja4(t *testing.T, hello []byte) string {
	t.Helper()
	r := hello[34:] // legacy_version, random
	r = r[1+int(r[0]):]
	n := int(binary.BigEndian.Uint16(r))
	var ciphers []string
	for i := 0; i < n; i += 2 {
		if v := binary.BigEndian.Uint16(r[2+i:]); !grease(v) {
			ciphers = append(ciphers, fmt.Sprintf("%04x", v))
		}
	}
	r = r[2+n:]
	r = r[1+int(r[0]):]
	ext := r[2 : 2+int(binary.BigEndian.Uint16(r))]
	var exts, sigs []string
	sni, alpn, v13 := false, "00", false
	count := 0
	for len(ext) >= 4 {
		typ, l := binary.BigEndian.Uint16(ext), int(binary.BigEndian.Uint16(ext[2:]))
		body := ext[4 : 4+l]
		ext = ext[4+l:]
		if grease(typ) {
			continue
		}
		count++
		switch typ {
		case 0x0000:
			sni = true
			continue
		case 0x0010:
			p := body[3 : 3+int(body[2])]
			alpn = string(p[0]) + string(p[len(p)-1])
			continue
		case 0x000d:
			for i := 2; i+1 < len(body); i += 2 {
				sigs = append(sigs, fmt.Sprintf("%04x", binary.BigEndian.Uint16(body[i:])))
			}
		case 0x002b:
			for i := 1; i+1 < len(body); i += 2 {
				if binary.BigEndian.Uint16(body[i:]) == 0x0304 {
					v13 = true
				}
			}
		}
		exts = append(exts, fmt.Sprintf("%04x", typ))
	}
	if !v13 {
		t.Fatal("ClientHello does not offer TLS 1.3")
	}
	d := "i"
	if sni {
		d = "d"
	}
	sort.Strings(ciphers)
	sort.Strings(exts)
	h := func(s string) string { x := sha256.Sum256([]byte(s)); return hex.EncodeToString(x[:])[:12] }
	return fmt.Sprintf("t13%s%02d%02d%s_%s_%s", d, len(ciphers), count, alpn, h(strings.Join(ciphers, ",")), h(strings.Join(exts, ",")+"_"+strings.Join(sigs, ",")))
}

// captureHello accepts one connection and returns its ClientHello body.
func captureHello(t *testing.T, dial func(addr string)) []byte {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go dial(ln.Addr().String())
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var rec []byte
	for {
		var h [5]byte
		if _, err := io.ReadFull(c, h[:]); err != nil || h[0] != 0x16 {
			t.Fatalf("no handshake record: %v", err)
		}
		b := make([]byte, binary.BigEndian.Uint16(h[3:]))
		if _, err := io.ReadFull(c, b); err != nil {
			t.Fatal(err)
		}
		rec = append(rec, b...)
		if len(rec) >= 4 && len(rec) >= 4+int(rec[1])<<16|int(rec[2])<<8|int(rec[3]) {
			break
		}
	}
	if rec[0] != 1 {
		t.Fatal("first handshake message is not a ClientHello")
	}
	return rec[4:]
}

// A device's handshake has Chrome's fingerprint, unlike Go's own.
func TestDoorDeviceHandshakeIsChromes(t *testing.T) {
	f := doorCredentials(t)
	device := captureHello(t, func(addr string) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, _ = dialDoor(ctx, addr, "127.0.0.1", f.client, f.sitePool, true)
	})
	got := ja4(t, device)
	if got != chromeJA4ToIP {
		t.Fatalf("device JA4 %s, Chrome's is %s", got, chromeJA4ToIP)
	}
	goHello := captureHello(t, func(addr string) {
		c, err := tls.Dial("tcp", addr, &tls.Config{ServerName: "127.0.0.1", RootCAs: f.sitePool, NextProtos: websiteALPN})
		if err == nil {
			c.Close()
		}
	})
	if g := ja4(t, goHello); g == chromeJA4ToIP || strings.HasSuffix(g, chromeJA4ToIP[11:]) {
		t.Fatalf("Go's own handshake already looks like Chrome (%s): the test proves nothing", g)
	} else {
		t.Logf("device %s (Chrome), Go's crypto/tls would be %s", got, g)
	}
}
