// SPDX-License-Identifier: Apache-2.0

//go:build !android

package awgadapter

import awgtun "github.com/amnezia-vpn/amneziawg-go/v3/tun"

func (m *Manager) createTunnel(name string, cfg Config) (awgtun.Device, error) {
	return awgtun.CreateTUN(name, cfg.Interface.MTU)
}
