// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"chimera.dev/awgadapter/configcompat/profile"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"sync"
	"time"

	tb "chimera.dev/tlsbridge"
)

func validateTLSCarrier(cfg Config, allowClient bool) ([]tb.Endpoint, error) {
	return profile.ValidateTLSCarrier(cfg, allowClient)
}

type tlsCandidateOwner struct {
	mu          sync.Mutex
	ports       []tb.Endpoint
	next        int
	backendPort uint16
	active      *managedCarrier
	poisoned    bool
}

// startWithCredentials consumes a fresh relay port only after TLS
// authentication and local UDP bind succeed. Failed dials reuse the same
// port because no relay socket remains open. Successful generations never
// reuse a port within this backend owner.
func (o *tlsCandidateOwner) startWithCredentials(ctx context.Context, cfg Config, cert tls.Certificate, roots *x509.CertPool, updateEndpoint func(string) error) (*managedCarrier, error) {
	if ctx == nil {
		return nil, errors.New("TLS carrier context required")
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.poisoned || o.active != nil {
		return nil, errors.New("TLS carrier requires verified prior shutdown")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ports, err := validateTLSCarrier(cfg, true)
	if err != nil {
		return nil, err
	}
	if o.backendPort != 0 && o.backendPort != cfg.Interface.ListenPort {
		return nil, errors.New("TLS carrier backend port cannot change within owner")
	}
	if o.ports == nil {
		o.ports = ports
	} else {
		if len(o.ports) != len(ports) {
			return nil, errors.New("TLS carrier relay pool cannot change within owner")
		}
		for i := range ports {
			if o.ports[i].Local.String() != ports[i].Local.String() || o.ports[i].Peer.String() != ports[i].Peer.String() {
				return nil, errors.New("TLS carrier relay pool cannot change within owner")
			}
		}
	}
	o.backendPort = cfg.Interface.ListenPort
	if o.next >= len(o.ports) {
		return nil, errors.New("TLS carrier relay port pool exhausted")
	}
	ep := o.ports[o.next]
	if updateEndpoint == nil && o.next > 0 {
		return nil, errors.New("TLS relay rotation requires backend endpoint owner")
	}
	if updateEndpoint != nil {
		if err := updateEndpoint(ep.Local.String()); err != nil {
			return nil, err
		}
	}
	lifetime, cancel := context.WithCancel(ctx)
	start := tb.StartClientMode
	if cfg.Interface.Carrier.Door {
		start = tb.StartClientDoor // roots: the website certificate
	}
	w, err := start(lifetime, cfg.Interface.Carrier.Remote, cfg.Interface.Carrier.ServerName, cert, roots, ep, tb.DefaultReadIdle, cfg.Interface.Carrier.PaddedFrames())
	if err != nil {
		cancel()
		return nil, err
	}
	o.next++
	m := &managedCarrier{mode: "tls", role: "client", cancel: cancel, done: make(chan struct{}), stop: w.Close}
	go func() {
		if err := w.Wait(); err != nil {
			m.lastErr = err.Error()
		}
		close(m.done)
	}()
	o.active = m
	return m, nil
}

func (o *tlsCandidateOwner) stop(limit time.Duration) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.poisoned {
		return errors.New("TLS carrier termination remains unverified")
	}
	if o.active == nil {
		return nil
	}
	if err := o.active.closeWithin(limit); err != nil {
		o.poisoned = true
		return err
	}
	o.active = nil
	return nil
}
