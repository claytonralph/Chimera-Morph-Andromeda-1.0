// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"context"
	"errors"
	"testing"
)

func TestServerGatewayObserverLifecycle(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var o serverGatewayObserver
	calls := 0
	o.sample(cancel)
	if ctx.Err() != nil {
		t.Fatal("inactive observation cancelled ordinary session")
	}
	if err := o.start(func() (func() error, error) {
		return func() error {
			calls++
			if calls > 1 {
				return errors.New("fixture private detail")
			}
			return nil
		}, nil
	}); err != nil {
		t.Fatal(err)
	}
	o.sample(cancel)
	if ctx.Err() != nil {
		t.Fatal("healthy observer stopped server")
	}
	o.sample(cancel)
	if ctx.Err() == nil {
		t.Fatal("lost prerequisites not reported to server")
	}
	o.sample(cancel)
	err := o.stop()
	if err == nil || calls != 2 || o.stop() != err {
		t.Fatal("terminal failure not retained", err, calls)
	}
	if err := o.start(func() (func() error, error) { t.Fatal("retired observer reopened"); return nil, nil }); err == nil {
		t.Fatal("retired observer started")
	}
}

func TestServerGatewayObserverStartupFailure(t *testing.T) {
	var o serverGatewayObserver
	if err := o.start(func() (func() error, error) { return nil, errors.New("fixture private detail") }); err == nil || o.stop() != err {
		t.Fatal("startup failure not retained", err)
	}
}
