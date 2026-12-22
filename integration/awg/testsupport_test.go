// SPDX-License-Identifier: Apache-2.0

// Entry points the tests drive. They live in a test file so they are not
// part of the shipped binaries.

package awgadapter

import (
	"context"
	"errors"

	c "chimera.dev/contracts"
	tb "chimera.dev/tlsbridge"
)

// validateTLSCandidate is retained as a narrow compatibility helper for the
// independent candidate tests; production uses the complete relay pool.
func validateTLSCandidate(cfg Config) (tb.Endpoint, error) {
	ports, err := validateTLSCarrier(cfg, true)
	if err != nil {
		return tb.Endpoint{}, err
	}
	if len(ports) == 0 {
		return tb.Endpoint{}, errors.New("TLS client relay pool required")
	}
	return ports[0], nil
}

// start is retained for focused owner tests. Production loads credentials
// once in carrierConnector and calls startWithCredentials on each generation.
func (o *tlsCandidateOwner) start(ctx context.Context, cfg Config) (*managedCarrier, error) {
	if ctx == nil {
		return nil, errors.New("TLS carrier context required")
	}
	c := cfg.Interface.Carrier
	cert, roots, err := tb.LoadCredentials(c.Cert, c.Key, c.CA)
	if err != nil {
		return nil, err
	}
	return o.startWithCredentials(ctx, cfg, cert, roots, nil)
}

// ProfileRequestsFullTunnel reports whether a parsed profile selects the
// Linux application full tunnel (kill switch, default route, VPN DNS).
func ProfileRequestsFullTunnel(cfg Config) bool { return fullTunnelRequested(cfg) }

// NewManagerWithNetworkConfigurator lets tests observe the network plans the
// manager applies, in place of the native executor.
func NewManagerWithNetworkConfigurator(logf LogFunc, network c.NetworkConfigurator) (*Manager, error) {
	if network == nil {
		return nil, errors.New("network configurator required")
	}
	return &Manager{logf: logf, network: network}, nil
}

func (m *Manager) applyNetworkPlan(plan c.NetworkPlan) (func() error, error) {
	return applyNetworkPlanWith(m.network, plan)
}
