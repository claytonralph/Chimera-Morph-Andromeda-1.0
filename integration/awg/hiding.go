// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"errors"

	"chimera.dev/contracts"
	"chimera.dev/dataplaneengine"
	awgdevice "github.com/amnezia-vpn/amneziawg-go/v3/device"
)

// smallWire is the smaller of the two packet sizes used while hiding.
// The device's acknowledgements and other short packets get it, everything else is
// full.
const smallWire = 300

type hidingOutput struct {
	hiding *dataplaneengine.Hiding[*awgdevice.Peer]
}

func (o *hidingOutput) SendPackets(p *awgdevice.Peer, packets [][]byte) { p.ChimeraSend(packets) }
func (o *hidingOutput) SendCover(p *awgdevice.Peer, full bool) {
	p.ChimeraCover(o.hiding.Cover(p, full))
}

// connectHiding lets this device send, take in and ignore cover traffic. A
// server follows each of its devices; a device follows the app's setting.
func connectHiding(dev *awgdevice.Device, t *coreTun, server bool) {
	out := &hidingOutput{}
	hiding := dataplaneengine.NewHiding(server, out)
	out.hiding = hiding
	t.hiding = hiding
	dev.SetChimeraCoverHooks(awgdevice.ChimeraCoverHooks{
		Take:     hiding.Take,
		Received: hiding.Heard,
		Keepalive: func(p *awgdevice.Peer) []byte {
			if hiding.Mode(p) == dataplaneengine.HideOff {
				return nil
			}
			return hiding.Cover(p, false)
		},
	})
}

func hidingServer(cfg Config) bool {
	for _, p := range cfg.Peers {
		if p.Endpoint != "" {
			return false
		}
	}
	return true
}

// SetHiding chooses how much this device hides its traffic patterns: off,
// light or strong. It applies at once and to later connections.
func (m *Manager) SetHiding(mode string) error {
	v, ok := dataplaneengine.ParseHideMode(mode)
	if !ok {
		return errors.New("hiding must be off, light or strong")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.hideMode = v
	m.applyHiding()
	return nil
}

func (m *Manager) applyHiding() {
	if m.dev == nil || m.core == nil || m.hidePeer == nil {
		return
	}
	m.core.hiding.Set(m.hidePeer, m.hideMode)
}

func (m *Manager) hidingStatus() *contracts.HidingStatus {
	if m.dev == nil || m.core == nil || m.hidePeer == nil {
		return nil
	}
	h := m.core.hiding
	return &contracts.HidingStatus{Mode: h.Mode(m.hidePeer).String(), BothWays: h.Answered(m.hidePeer), Covers: h.Covers()}
}

// SetHiding passes the setting on to the device owner.
func (a *ApplicationManager) SetHiding(mode string) error { return a.manager.SetHiding(mode) }
