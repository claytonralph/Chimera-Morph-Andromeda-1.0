// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"context"

	c "chimera.dev/contracts"
	"chimera.dev/contracts/lifecycle"
)

// ApplicationManager is the compatibility composition boundary. Core owns
// session generations, admission, release and read-only observation; Manager
// remains the sole native resource and device owner.
var _ c.SessionBackend = (*ApplicationManager)(nil)

type ApplicationManager struct {
	manager *Manager
	connect func(string, string) error
	owner   *lifecycle.Owner
}

func NewApplicationManager(m *Manager) *ApplicationManager {
	a := &ApplicationManager{manager: m, connect: m.Connect}
	a.owner = lifecycle.New(func(profile, iface string) (lifecycle.Attempt, c.Capability) {
		b := NewContractBackend(m, profile, iface)
		b.captureDetail = true
		b.connect = func() error { return a.connect(profile, iface) }
		return b, c.CapabilityEvents | b.nativeExecution
	}, func() lifecycle.Attempt { return &ContractBackend{manager: m, captureDetail: true} })
	return a
}

func (a *ApplicationManager) Connect(profile, iface string) error {
	return a.ConnectContext(context.Background(), profile, iface)
}
func (a *ApplicationManager) ConnectContext(ctx context.Context, profile, iface string) error {
	return a.owner.Connect(ctx, profile, iface)
}
func (a *ApplicationManager) Disconnect() error     { return a.owner.Disconnect() }
func (a *ApplicationManager) Status() Status        { return a.manager.Status() }
func (a *ApplicationManager) Wait() <-chan struct{} { return a.manager.Wait() }
func (a *ApplicationManager) Observe(ctx context.Context, collect func(context.Context, c.Generation, c.ObservationSource) error) error {
	return a.owner.Observe(ctx, collect)
}

// Local adapter readback supplies the existing outcome without allowing Core
// access to a Manager, profile syntax, native resources or backend hooks.
func (b *ContractBackend) Outcome() lifecycle.Outcome {
	b.mu.Lock()
	defer b.mu.Unlock()
	return lifecycle.Outcome{Generation: b.generation, Active: b.active, CleanupError: b.stopErr, Detail: b.operationErr}
}
func (b *ContractBackend) ForgetInput() { b.mu.Lock(); defer b.mu.Unlock(); b.connect = nil }
func (b *ContractBackend) ClearDetail() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.stopErr == nil {
		b.operationErr = nil
	}
}

var _ lifecycle.Attempt = (*ContractBackend)(nil)
