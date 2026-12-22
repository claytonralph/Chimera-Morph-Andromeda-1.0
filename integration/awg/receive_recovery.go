// SPDX-License-Identifier: Apache-2.0

package awgadapter

import "chimera.dev/transportcontrol/recovery"

// AWG-specific method mapping only. Recovery policy belongs to Core.
type receiveRecoveryDevice interface {
	ChimeraReceiveGeneration() uint64
	ChimeraRecoverReceive(uint64) (uint64, bool, error)
	Wait() chan struct{}
}

type receiveDeviceBridge struct{ dev receiveRecoveryDevice }

func (b receiveDeviceBridge) Generation() uint64 { return b.dev.ChimeraReceiveGeneration() }
func (b receiveDeviceBridge) Recover(g uint64) (uint64, bool, error) {
	return b.dev.ChimeraRecoverReceive(g)
}
func (b receiveDeviceBridge) Done() <-chan struct{} { return b.dev.Wait() }

var _ recovery.Device = receiveDeviceBridge{}

type receiveRecovery = recovery.Recovery

const (
	rxRecovering = recovery.Recovering
	rxFailed     = recovery.Exhausted
	rxRebound    = recovery.ReboundUnverified
)

func newReceiveRecovery(dev receiveRecoveryDevice, logf func(string, ...any), inbound func() uint64) *receiveRecovery {
	return recovery.New(receiveDeviceBridge{dev}, logf, inbound)
}
