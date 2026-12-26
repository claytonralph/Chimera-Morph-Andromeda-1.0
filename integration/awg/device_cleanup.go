// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"errors"
	awgdevice "github.com/amnezia-vpn/amneziawg-go/v3/device"
)

var errBackendSocketCleanup = errors.New("backend socket cleanup unverified")
var errBackendTerminationUnconfirmed = errors.New("backend termination unconfirmed")

// A close return is not sufficient if the originally owned device still
// reports a live or unavailable termination signal. Never wait indefinitely.
func verifyDeviceTermination(done <-chan struct{}) error {
	select {
	case <-done:
		return nil
	default:
		return errBackendTerminationUnconfirmed
	}
}

// The pinned backend emits this exact format when downLocked encounters a
// BindClose failure. Do not retain potentially sensitive error arguments.
// Tracking the diagnostic avoids hiding the concrete native bind type.
func (t *coreTun) observeBackendError(format string) {
	if format == "Bind close failed: %v" {
		t.bindCloseFailed.Store(true)
	}
}

// Device.Close discards native TUN and BindClose errors. The core TUN owns
// the single underlying Close and retains its outcome even if the device
// closed itself asynchronously. Preserve the upstream close ordering and
// report both outcomes to the manager's sticky cleanup state.
func closeOwnedDevice(dev *awgdevice.Device, t *coreTun) error {
	done := dev.Wait()
	dev.Close()
	err := verifyDeviceTermination(done)
	if t == nil {
		return err
	}
	err = errors.Join(err, t.Close())
	t.hiding.Close()
	t.packetRuntime.Release()
	if t.bindCloseFailed.Load() {
		err = errors.Join(err, errBackendSocketCleanup)
	}
	return err
}
