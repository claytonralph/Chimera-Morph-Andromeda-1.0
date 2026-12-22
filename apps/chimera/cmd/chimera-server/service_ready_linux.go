//go:build linux

// SPDX-License-Identifier: Apache-2.0
package main

import (
	"chimera.dev/chimeraapp/internal/sessionlifecycle"
	"chimera.dev/contracts"
	"context"
	"errors"
	"net"
	"strings"
	"time"
)

// notifyServiceReady connects the existing server lifecycle to systemd.
// A manual invocation without a supervisor has no notification requirement.
func notifyServiceReady(socket string) error {
	return notifyService(socket, "READY=1\nSTATUS=VPN interface started; peer traffic not confirmed")
}

// Stopping is an observation of teardown beginning, not proof of cleanup.
func notifyServiceStopping(socket string) error {
	return notifyService(socket, "STOPPING=1\nSTATUS=Session teardown in progress; resource cleanup not yet confirmed")
}

func notifyService(socket, msg string) error {
	if socket == "" {
		return nil
	}
	if !strings.HasPrefix(socket, "/") && !strings.HasPrefix(socket, "@") {
		return errors.New("invalid service notification socket")
	}
	if len(socket) < 2 {
		return errors.New("invalid service notification socket")
	}
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: socket, Net: "unixgram"})
	if err != nil {
		return errors.New("service notification socket unavailable")
	}
	defer c.Close()
	if err := c.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return err
	}
	n, err := c.Write([]byte(msg))
	if err != nil || n != len(msg) {
		return errors.New("service notification not delivered")
	}
	return nil
}

// Confirm the same owner remains live immediately before native auxiliary
// admission and supervisor readiness. This is local evidence only, not a
// handshake or Internet-connectivity assertion. A connecting supervised
// carrier is not a terminated carrier and retains its existing semantics.
func confirmServerOwner(ctx context.Context, manager contracts.SessionBackend) error {
	if sessionlifecycle.MissingOwner(ctx) || sessionlifecycle.MissingOwner(manager) {
		return errors.New("server readiness owner unavailable")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	done := manager.Wait()
	if err := sessionlifecycle.CheckLive(done); err != nil {
		return err
	}
	status := manager.Status()
	if !status.Active || status.Carrier.StoppedUnexpectedly {
		return errors.New("server backend startup not confirmed")
	}
	if sessionlifecycle.FailedStartupState(status.ConnectionState) {
		return errors.New("server backend startup not confirmed")
	}
	return errors.Join(ctx.Err(), sessionlifecycle.CheckLive(done))
}
