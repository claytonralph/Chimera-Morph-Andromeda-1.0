// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Original Chimera contribution.
package main

import (
	"context"
	"errors"
	"sync"
)

// The server owns a single optional prerequisite observer. It never
// changes native policy or claims that an Internet path has been established.
type serverGatewayObserver struct {
	mu      sync.Mutex
	check   func() error
	failed  error
	retired bool
}

func (o *serverGatewayObserver) start(open func() (func() error, error)) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.retired || o.check != nil || o.failed != nil || open == nil {
		return errors.New("gateway prerequisite observer unavailable")
	}
	check, err := open()
	if err != nil || check == nil {
		o.failed = errors.New("gateway startup prerequisites unavailable")
		return o.failed
	}
	o.check = check
	return nil
}

func (o *serverGatewayObserver) sample(cancel context.CancelFunc) {
	o.mu.Lock()
	if o.retired || o.failed != nil || o.check == nil {
		o.mu.Unlock()
		return
	}
	if o.check() == nil {
		o.mu.Unlock()
		return
	}
	o.failed = errors.New("gateway forwarding prerequisites lost; stopping server")
	o.mu.Unlock()
	cancel()
}

func (o *serverGatewayObserver) stop() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.retired = true
	o.check = nil
	return o.failed
}
