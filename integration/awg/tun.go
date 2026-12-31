// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"chimera.dev/contracts"
	"chimera.dev/dataplaneengine"
	morph "chimera.dev/morphengine/morph"
	"errors"
	awgdevice "github.com/amnezia-vpn/amneziawg-go/v3/device"
	awgtun "github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"io"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

type coreTun struct {
	base                                                                                         awgtun.Device
	config                                                                                       *morph.DeviceConfig
	packetRuntime                                                                                *dataplaneengine.PacketRuntime[*awgdevice.Peer]
	closed                                                                                       atomic.Bool
	closeOnce                                                                                    sync.Once
	closeErr                                                                                     error
	bindCloseFailed                                                                              atomic.Bool
	hiding                                                                                       *dataplaneengine.Hiding[*awgdevice.Peer]
	outboundPackets, inboundPackets, droppedPackets, inboundWriteErrors, inboundUncertainPackets atomic.Uint64
}

func newCoreTun(base awgtun.Device, cfg Config) (*coreTun, error) {
	t := &coreTun{base: base, config: cfg.Interface.InterfaceConfig.EngineConfiguration()}
	owner, err := dataplaneengine.NewPacketRuntime[*awgdevice.Peer](t.config, cfg.Interface.ChimeraMobility, cfg.Interface.ChimeraTransportControl, func() bool { return !t.closed.Load() })
	if err != nil {
		return nil, err
	}
	t.packetRuntime = owner
	return t, nil
}
func (t *coreTun) File() *os.File              { return t.base.File() }
func (t *coreTun) MTU() (int, error)           { return t.base.MTU() }
func (t *coreTun) Name() (string, error)       { return t.base.Name() }
func (t *coreTun) Events() <-chan awgtun.Event { return t.base.Events() }
func (t *coreTun) BatchSize() int              { return t.base.BatchSize() }

func (t *coreTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := t.base.Read(bufs, sizes, offset)
	if err != nil || n == 0 {
		return n, err
	}
	if offset < 0 || n < 0 || n > len(bufs) || n > len(sizes) {
		return 0, errors.New("TUN returned an invalid batch size or offset")
	}
	for i := 0; i < n; i++ {
		if sizes[i] < 0 || sizes[i] > len(bufs[i])-offset {
			return 0, errors.New("TUN returned an invalid packet length")
		}
	}
	t.outboundPackets.Add(uint64(n))
	return n, nil
}

func (t *coreTun) Write(bufs [][]byte, offset int) (int, error) {
	if offset < 0 {
		return 0, errors.New("negative TUN packet offset")
	}
	valid := make([][]byte, 0, len(bufs))
	original := make([]int, 0, len(bufs))
	batch := dataplaneengine.NewInboundBatch()
	for i, buf := range bufs {
		if offset > len(buf) {
			return 0, errors.New("TUN packet offset exceeds buffer length")
		}
		verdict := dataplaneengine.InspectAuthenticatedIP(buf[offset:])
		if !verdict.Valid {
			t.droppedPackets.Add(1)
			continue
		}
		batch.Admitted(i, len(verdict.Payload), 0)
		batch.InnerDataFound()
		valid = append(valid, buf[:offset+len(verdict.Payload)])
		original = append(original, i)
	}
	if len(valid) == 0 {
		return len(bufs), nil
	}
	raw, err := t.base.Write(valid, offset)
	n, uncertain, err := normalizeNativeWrite(runtime.GOOS, raw, len(valid), err)
	if err != nil {
		t.inboundWriteErrors.Add(1)
	}
	if uncertain > 0 {
		t.inboundUncertainPackets.Add(uint64(uncertain))
	}
	if n > 0 {
		now := time.Now()
		for i := 0; i < n; i++ {
			batch.ForwardedInner()
			t.packetRuntime.AccountInbound(now)
		}
		t.inboundPackets.Add(uint64(n))
	}
	if n == len(valid) && err == nil {
		return len(bufs), nil
	}
	consumed := 0
	if n > 0 {
		consumed = original[n-1] + 1
	} else if len(original) > 0 {
		consumed = original[0]
	}
	return consumed, err
}

// Pinned upstream Linux NativeTun.Write reports bytes, potentially after GRO
// combines multiple input packets; Windows reports input packets processed.
// A successful Linux batch therefore counts all logical input packets, not
// bytes or physical kernel writes. On error the byte total cannot identify
// which packets succeeded: report uncertainty instead of fabricating counts.
// Windows can silently drop on ring overflow, so these counters mean native
// TUN accepted/processed logical input, not independently proven delivery.
func normalizeNativeWrite(platform string, raw, submitted int, err error) (confirmed, uncertain int, result error) {
	if submitted == 0 {
		return 0, 0, err
	}
	if platform == "linux" || platform == "android" {
		if raw < 0 {
			return 0, submitted, errors.Join(err, errors.New("negative native TUN byte count"))
		}
		if err != nil {
			return 0, submitted, err
		}
		if raw == 0 {
			return 0, submitted, io.ErrShortWrite
		}
		return submitted, 0, nil
	}
	if raw < 0 || raw > submitted {
		return 0, submitted, errors.Join(err, errors.New("invalid native TUN packet count"))
	}
	if raw != submitted && err == nil {
		err = io.ErrShortWrite
	}
	return raw, 0, err
}

func (t *coreTun) Close() error {
	t.closeOnce.Do(func() {
		t.closed.Store(true)
		t.closeErr = t.base.Close()
	})
	return t.closeErr
}

// Backend callbacks translate only metadata; the neutral owner makes all engine decisions.
func (t *coreTun) selectWirePadding(peer *awgdevice.Peer, inner, framed, overhead, mtu, maximum int) int {
	if t.hiding.Mode(peer) != dataplaneengine.HideOff {
		if framed <= smallWire && smallWire < maximum && t.hiding.SmallPackets(peer) {
			return smallWire - framed
		}
		return maximum - framed
	}
	return t.packetRuntime.SelectWirePadding(peer, inner, framed, overhead, mtu, maximum)
}
func (t *coreTun) beforeSend(peer *awgdevice.Peer, samples []awgdevice.ChimeraSendSample) func(error) {
	batch := dataplaneengine.NewOutboundBatch()
	for _, s := range samples {
		batch.Add(s.Keepalive, s.Inner, s.Sealed, s.Extra)
	}
	return t.packetRuntime.BeforeSend(peer, batch, len(samples))
}
func (t *coreTun) observePeerReceive(peer *awgdevice.Peer, count uint64) {
	t.packetRuntime.ObservePeerReceive(peer, count)
	t.hiding.Received(peer, int(count))
}
func (t *coreTun) observeEndpoint(peer *awgdevice.Peer, previous, current string) {
	t.packetRuntime.ObserveEndpoint(peer, previous, current)
}

type RuntimeEvidence = contracts.RuntimeEvidence

func (t *coreTun) runtimeEvidence() RuntimeEvidence { return t.packetRuntime.Evidence() }
