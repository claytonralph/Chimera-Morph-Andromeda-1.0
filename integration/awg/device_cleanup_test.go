// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"errors"
	awgconn "github.com/amnezia-vpn/amneziawg-go/v3/conn"
	awgdevice "github.com/amnezia-vpn/amneziawg-go/v3/device"
	"sync/atomic"
	"testing"
)

type cleanupFaultTUN struct {
	*loopbackPacketDevice
	calls atomic.Int32
}

var errLabTUNClose = errors.New("lab TUN close failure")

func (t *cleanupFaultTUN) Close() error {
	t.calls.Add(1)
	_ = t.loopbackPacketDevice.Close()
	return errLabTUNClose
}
func TestOwnedDeviceRetainsActualTUNCloseFailure(t *testing.T) {
	base := &cleanupFaultTUN{loopbackPacketDevice: newLoopbackPacketDevice()}
	wrapped, err := newCoreTun(base, Config{})
	if err != nil {
		t.Fatal(err)
	}
	dev := awgdevice.NewDevice(wrapped, awgconn.NewDefaultBind(), &awgdevice.Logger{Verbosef: func(string, ...any) {}, Errorf: func(f string, _ ...any) { wrapped.observeBackendError(f) }})
	dev.Close()
	for i := 0; i < 2; i++ {
		if err := closeOwnedDevice(dev, wrapped); !errors.Is(err, errLabTUNClose) {
			t.Fatal(err)
		}
	}
	if base.calls.Load() != 1 {
		t.Fatal(base.calls.Load())
	}
}
func TestOwnedDeviceRecordsOnlyPinnedBindError(t *testing.T) {
	wrapped, err := newCoreTun(newLoopbackPacketDevice(), Config{})
	if err != nil {
		t.Fatal(err)
	}
	dev := awgdevice.NewDevice(wrapped, awgconn.NewDefaultBind(), &awgdevice.Logger{Verbosef: func(string, ...any) {}, Errorf: func(f string, _ ...any) { wrapped.observeBackendError(f) }})
	wrapped.observeBackendError("unrelated")
	if wrapped.bindCloseFailed.Load() {
		t.Fatal("false cleanup failure")
	}
	wrapped.observeBackendError("Bind close failed: %v")
	if err := closeOwnedDevice(dev, wrapped); !errors.Is(err, errBackendSocketCleanup) {
		t.Fatal(err)
	}
}

type cleanupFaultBind struct {
	awgconn.Bind
	fail atomic.Bool
}

func (b *cleanupFaultBind) Close() error {
	err := b.Bind.Close()
	if b.fail.Load() {
		return errors.Join(err, errors.New("lab socket close failure"))
	}
	return err
}
func TestOwnedDeviceRetainsActualBindCloseFailure(t *testing.T) {
	wrapped, err := newCoreTun(newLoopbackPacketDevice(), Config{})
	if err != nil {
		t.Fatal(err)
	}
	bind := &cleanupFaultBind{Bind: awgconn.NewStdNetBind()}
	dev := awgdevice.NewDevice(wrapped, bind, &awgdevice.Logger{Verbosef: func(string, ...any) {}, Errorf: func(f string, _ ...any) { wrapped.observeBackendError(f) }})
	defer dev.Close()
	if err = dev.Up(); err != nil {
		t.Fatal(err)
	}
	bind.fail.Store(true)
	dev.Close()
	if err = closeOwnedDevice(dev, wrapped); !errors.Is(err, errBackendSocketCleanup) {
		t.Fatal(err)
	}
}
