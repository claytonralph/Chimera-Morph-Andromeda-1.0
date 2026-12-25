// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import "testing"

func TestWirePayloadLimit(t *testing.T) {
	for _, tt := range []struct {
		name                        string
		tun, path, frame, max, want int
	}{
		{"legacy default", 1420, 0, 32, 65535, 1452},
		{"legacy reduced tun", 1380, 0, 32, 65535, 1412},
		{"ipv6 path headroom", 1380, 1500, 32, 65535, 1452},
		{"same tunnel with lower path", 1380, 1400, 32, 65535, 1352},
		{"default tunnel and ipv6 path", 1420, 1500, 32, 65535, 1452},
		{"max buffer clamps", 1380, 9000, 32, 1500, 1500},
		{"legacy buffer clamps", 30000, 0, 32, 2000, 2000},
		{"too small tunnel", 0, 1500, 32, 65535, 0},
		{"negative tunnel", -1, 1500, 32, 65535, 0},
		{"negative path", 1380, -1, 32, 65535, 0},
		{"invalid path low", 1380, 575, 32, 65535, 0},
		{"minimum path", 1380, 576, 32, 65535, 528},
		{"invalid path high", 1380, 9001, 32, 65535, 0},
		{"zero frame", 1380, 1500, 0, 65535, 0},
		{"frame larger than buffer", 1380, 1500, 33, 32, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := WirePayloadLimit(tt.tun, tt.path, tt.frame, tt.max); got != tt.want {
				t.Fatalf("got %d, want %d", got, tt.want)
			}
		})
	}
}

func TestHeadroomMakesFullSizedPacketMorphable(t *testing.T) {
	// The 1380-byte TUN packet becomes a 1412-byte encrypted payload.
	// A 1500-byte IPv6 path permits up to 1452 bytes of UDP payload.
	packet := 1380 + 32
	legacy := WirePayloadLimit(1380, 0, 32, 65535)
	enlarged := WirePayloadLimit(1380, 1500, 32, 65535)
	if SelectLivePadding(packet, legacy, 65535, 96, ProfileWide, 29) != 0 {
		t.Fatal("legacy must have no headroom")
	}
	got := SelectLivePadding(packet, enlarged, 65535, 96, ProfileWide, 29)
	if got != 29 {
		t.Fatalf("headroom expected 29 extra bytes, got %d", got)
	}
	if got+packet > enlarged || got+packet+OuterIPv6UDPOverhead > 1500 {
		t.Fatal("path ceiling exceeded")
	}
	if SelectLivePadding(1452, enlarged, 65535, 96, ProfileWide, 29) != 0 {
		t.Fatal("must not pad packet at ceiling")
	}
}

func TestWireLimitRandomizedBounds(t *testing.T) {
	var x uint32 = 0x1337FEED
	for i := 0; i < 250000; i++ {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		tun := int(x % 2000)
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		path := int(x % 9500)
		if i%7 == 0 {
			path = 0
		}
		limit := WirePayloadLimit(tun, path, 32, 65535)
		if limit < 0 || limit > 65535 {
			t.Fatalf("invalid limit %d", limit)
		}
		if path >= MinConfiguredPathMTU && path <= MaxConfiguredPathMTU && limit > path-OuterIPv6UDPOverhead {
			t.Fatalf("path %d exceeded by %d", path, limit)
		}
	}
}
