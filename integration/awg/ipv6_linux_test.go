// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"os"
	"strings"
	"testing"
)

func TestLinuxHasIPv6(t *testing.T) {
	for _, c := range []struct {
		all, def string
		want     bool
	}{{"0\n", "0\n", true}, {"1\n", "0\n", false}, {"0\n", "1\n", false}, {"", "", false}} {
		got := linuxHasIPv6(func(p string) ([]byte, error) {
			v := c.def
			if strings.Contains(p, "/all/") {
				v = c.all
			}
			if v == "" {
				return nil, os.ErrNotExist
			}
			return []byte(v), nil
		})
		if got != c.want {
			t.Errorf("%+v: %t", c, got)
		}
	}
}

func TestIPv6Gateway(t *testing.T) {
	zero := strings.Repeat("0", 32)
	tunnel := zero + " 00 " + zero + " 00 " + zero + " 00000400 00000001 00000000 00000001 chimera0\n"
	none := zero + " 00 " + zero + " 00 " + zero + " ffffffff 00000001 00000000 00200200       lo\n"
	home := zero + " 00 " + zero + " 00 fe800000000000000000000000000001 00000400 00000001 00000000 00450003     eth0\n"
	if got := ipv6Gateway(tunnel + none + home); got != "eth0/fe80::1" {
		t.Error(got)
	}
	if got := ipv6Gateway(tunnel + none); got != "" {
		t.Error("the tunnel was taken for the network:", got)
	}
}
