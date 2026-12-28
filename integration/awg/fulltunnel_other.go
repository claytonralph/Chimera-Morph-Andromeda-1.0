// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !windows && !darwin

package awgadapter

import "errors"

func (m *Manager) startFullTunnel(iface string, cfg Config) (func() error, error) {
	return nil, errors.New("full tunnel (0.0.0.0/0) in the desktop application is implemented on Linux; on this platform use split-tunnel AllowedIPs")
}
