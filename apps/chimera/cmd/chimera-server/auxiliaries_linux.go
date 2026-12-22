// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Original Chimera contribution.
package main

import (
	"context"
	"errors"
	"log"
	"net"
	"time"

	"chimera.dev/controller/telemetry/sessiondiag"
)

// serverAuxiliaries owns only the already supported server observation,
// optional probe listener and supervisor notifications. The caller retains
// the existing session admission and native resource cleanup authority.
// Start and stop are called serially by the existing server session owner.
type serverAuxiliaries struct {
	confirmReady    func() error // local backend readback supplied by existing owner
	stopDiagnostics func() error
	listener        net.Listener
	probeStop       chan struct{}
	probeDone       chan struct{}
	probeServeErr   error // read only after probeDone closes
	logStop         chan struct{}
	logDone         chan struct{}
	socket          string
	ready           bool
	stopped         bool
	stopErr         error
}

// enduranceReportInterval spaces the server's endurance summary lines. The
// probe runs by default, so a short interval would flood the system journal.
const enduranceReportInterval = 10 * time.Minute

func (a *serverAuxiliaries) start(ctx context.Context, cancel context.CancelFunc, sample func(context.Context), socket string, acquire func() (net.Listener, error), serve func(net.Listener) error, report func()) error {
	a.socket = socket
	if ctx.Err() != nil {
		return nil
	}
	stop, err := sessiondiag.StartWatch(ctx, 3*time.Second, 3*time.Second, sample)
	if err != nil {
		return errors.New("diagnostic observer initialization failed")
	}
	a.stopDiagnostics = stop
	if acquire != nil {
		if serve == nil || report == nil {
			return errors.New("endurance owner unavailable")
		}
		l, err := acquire()
		if err != nil || l == nil {
			if l != nil {
				err = errors.Join(err, l.Close())
			}
			return errors.Join(errors.New("endurance listener unavailable"), err)
		}
		a.listener = l
		a.probeStop = make(chan struct{})
		a.probeDone = make(chan struct{})
		go func() {
			defer close(a.probeDone)
			err := serve(l)
			select {
			case <-a.probeStop:
				if err != nil && !errors.Is(err, net.ErrClosed) {
					a.probeServeErr = err
				}
			default:
				a.probeServeErr = errors.Join(errors.New("endurance probe stopped unexpectedly"), err)
				cancel()
			}
		}()
		a.logStop = make(chan struct{})
		a.logDone = make(chan struct{})
		go func() {
			defer close(a.logDone)
			tick := time.NewTicker(enduranceReportInterval)
			defer tick.Stop()
			for {
				select {
				case <-a.logStop:
					return
				case <-tick.C:
					report()
				}
			}
		}()
		log.Print("Endurance tunnel probe ready")
	}
	if ctx.Err() != nil {
		return nil
	}
	if a.confirmReady != nil {
		if err := a.confirmReady(); err != nil {
			return err
		}
	}
	if ctx.Err() != nil {
		return nil
	}
	if err := notifyServiceReady(socket); err != nil {
		return errors.Join(errors.New("service readiness notification failed"), err)
	}
	a.ready = true
	return nil
}

// stop is safe after partial startup. Close auxiliary admission first, then
// join all workers before the session owner proceeds with native teardown.
// Only the manager determines whether native resource cleanup was confirmed.
func (a *serverAuxiliaries) stop() error {
	if a.stopped {
		return a.stopErr
	}
	a.stopped = true
	if a.ready {
		if err := notifyServiceStopping(a.socket); err != nil {
			log.Print("Service stopping notification unavailable; continuing teardown")
		}
		a.ready = false
	}
	if a.logStop != nil {
		close(a.logStop)
	}
	if a.listener != nil {
		close(a.probeStop)
		if err := a.listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			a.stopErr = errors.Join(a.stopErr, errors.New("endurance listener closure unconfirmed"))
		}
	}
	if a.stopDiagnostics != nil {
		if err := a.stopDiagnostics(); err != nil {
			a.stopErr = errors.Join(a.stopErr, errors.New("diagnostic observer unavailable"))
		}
	}
	if a.logDone != nil {
		<-a.logDone
	}
	if a.probeDone != nil {
		<-a.probeDone
		a.stopErr = errors.Join(a.stopErr, a.probeServeErr)
	}
	return a.stopErr
}
