// SPDX-License-Identifier: Apache-2.0

package contracts

import (
	"context"
	"errors"
	"net/netip"
	"time"
)

// Generation is a caller-assigned, nonzero, monotonically increasing session
// identifier, not a socket/recovery generation. Never reuse an admitted value.
type Generation uint64

type Capability uint64

const (
	CapabilityPeers Capability = 1 << iota
	CapabilityKeys
	CapabilityOpaquePackets
	CapabilityEvents
	CapabilityNativeMorph
	CapabilityNativeGenome
)
const knownCapabilities = CapabilityPeers | CapabilityKeys | CapabilityOpaquePackets | CapabilityEvents | CapabilityNativeMorph | CapabilityNativeGenome

type Capabilities struct{ Supported Capability }

func (c Capabilities) Has(required Capability) bool {
	return required & ^knownCapabilities == 0 && c.Supported&required == required
}

var (
	ErrUnsupported       = errors.New("backend capability unsupported")
	ErrStaleGeneration   = errors.New("stale backend generation")
	ErrInvalidGeneration = errors.New("invalid backend generation")
	ErrActive            = errors.New("backend session active")
	ErrInactive          = errors.New("backend session inactive")
	ErrClosed            = errors.New("backend closed")
	ErrBackendFailure    = errors.New("backend operation failed")
	ErrEventGap          = errors.New("backend event history unavailable")
	ErrPeerNotFound      = errors.New("backend peer not found")
	ErrInvalidPacket     = errors.New("invalid opaque packet")
)

// Backend is the mandatory lifecycle and health contract. The host supplies
// configuration and authorised resources through adapter composition, not here.
// Calls are serialized for lifecycle admission; cancellation before admission
// prevents effects. Once admitted, a synchronous operation returns its actual
// outcome, even if cancellation arrives during execution. Close is terminal and
// idempotent, including sticky cleanup failures. Stop is idempotent for the most
// recent admitted generation; all earlier generations must be rejected.
type Backend interface {
	Capabilities() Capabilities
	Start(context.Context, Generation, Capability) error
	Stop(context.Context, Generation) error
	Close(context.Context) error
	Health(context.Context, Generation) (Health, error)
}

// CheckCapabilities validates the complete capability declaration and the
// requested subset. Native execution flags describe qualified adapter
// operations, not independent policy or protected activation permission.
func CheckCapabilities(b Backend, required Capability) error {
	if b == nil {
		return ErrUnsupported
	}
	advertised := b.Capabilities()
	if advertised.Supported & ^knownCapabilities != 0 || !advertised.Has(required) {
		return ErrUnsupported
	}
	if _, ok := b.(PeerManager); advertised.Supported&CapabilityPeers != 0 && !ok {
		return ErrUnsupported
	}
	if _, ok := b.(KeyManager); advertised.Supported&CapabilityKeys != 0 && !ok {
		return ErrUnsupported
	}
	if _, ok := b.(PacketTransport); advertised.Supported&CapabilityOpaquePackets != 0 && !ok {
		return ErrUnsupported
	}
	if _, ok := b.(EventSource); advertised.Supported&CapabilityEvents != 0 && !ok {
		return ErrUnsupported
	}
	return nil
}

type State uint8

const (
	StateDisconnected State = iota
	StateInitialised
	StateAuthenticated
	StateVerifiedDataplane
	StateDegraded
	StateRecovering
	StateReboundUnverified
	StateFailed
)

// Health is redacted local evidence. Counters are backend-local snapshots, may reset
// on peer replacement or a new generation, and do not establish remote delivery. Only a
// fresh authenticated dataplane verification may assert StateVerifiedDataplane.
type Health struct {
	Generation                 Generation
	State                      State
	AuthenticatedAt            time.Time
	LocalRXBytes, LocalTXBytes uint64
	CountersAvailable          bool
}

type PeerID string // opaque, adapter-resolved identifier; never diagnostic key material
// PeerSpec uses neutral network values. Adapter validates identity and owns any
// translation. The caller retains slices; implementations must copy on retention.
type PeerSpec struct {
	ID       PeerID
	Endpoint netip.AddrPort
	Allowed  []netip.Prefix
}

// PeerManager changes only the named peer within an active generation. Remove
// is idempotent; stale generation and absent peer key access must fail.
type PeerManager interface {
	PutPeer(context.Context, Generation, PeerSpec) error
	RemovePeer(context.Context, Generation, PeerID) error
}

// KeyManager actuates an explicitly authorised peer secret, not key generation
// or PQ policy. Values must never appear in errors, logs or events. No implicit
// fallback or reconfiguration of other peers. A successful write means applied.
type KeyManager interface {
	ReadPeerSecret(context.Context, Generation, PeerID) ([32]byte, error)
	WritePeerSecret(context.Context, Generation, PeerID, [32]byte) error
}

// OpaquePacket is already encrypted by the backend. No header reinterpretation,
// authentication assertion, plaintext or key material is permitted here.
// SendEncrypted delivers an inbound carrier packet to the backend; ReceiveEncrypted
// obtains an outbound backend packet for the carrier. Input is borrowed until
// return; returned bytes are caller-owned. Empty packets are invalid. Success
// means local acceptance only. Blocking operations must unblock on cancellation
// or session stop. Endpoint is the carrier-facing remote address.
type OpaquePacket struct {
	Endpoint netip.AddrPort
	Bytes    []byte
}
type PacketTransport interface {
	SendEncrypted(context.Context, Generation, OpaquePacket) error
	ReceiveEncrypted(context.Context, Generation) (OpaquePacket, error)
}

type EventKind uint8

const (
	EventStarted EventKind = iota + 1
	EventStopped
	EventFailed
	EventHealthChanged
)

// Event contains no free-form strings or secrets. Lifecycle events are required
// for an event-capable backend; health-change events are optional. Sequence starts at one per
// generation; Events returns strictly increasing events after the given cursor.
// Bounded retention must return ErrEventGap rather than silently skip history.
type Event struct {
	Generation Generation
	Sequence   uint64
	Kind       EventKind
	State      State
}
type EventSource interface {
	Events(context.Context, Generation, uint64) ([]Event, error)
}

// ObservationSource is the read-only subset used by diagnostics. The owner
// selects the current admitted generation; diagnostics cannot start or stop it.
type ObservationSource interface {
	Capabilities() Capabilities
	EventSource
	Health(context.Context, Generation) (Health, error)
}
