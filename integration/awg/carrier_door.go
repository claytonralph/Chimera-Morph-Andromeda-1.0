// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"strconv"

	"chimera.dev/awgadapter/configcompat/profile"
	"chimera.dev/door"
	qb "chimera.dev/quicbridge"
	tb "chimera.dev/tlsbridge"
)

// The website disguise for the managed carriers (Autopilot sets
// CarrierConfig.Door). The server shows its website certificate to everyone
// and serves the website to anyone who is not a device; devices prove
// themselves inside the encrypted connection (package door).

// doorWebsite is the decoy site: the operator's folder when it holds an
// index.html, otherwise pages generated from the website certificate, so a
// server keeps the same pages across restarts and no two servers match.
func doorWebsite(c CarrierConfig, site tls.Certificate) (*door.Site, error) {
	seed := sha256.Sum256(append([]byte("chimera website\x00"), site.Certificate[0]...))
	return door.NewSite(c.SiteDir, seed[:], c.AltSvc)
}

// doorServerParts loads what every disguised server needs: the website
// credential and the verifier for device proofs.
func doorServerParts(c CarrierConfig) (tls.Certificate, *door.Verifier, *door.Site, error) {
	site, err := qb.LoadTLSKeyPair(c.Cert, c.Key)
	if err != nil {
		return tls.Certificate{}, nil, nil, err
	}
	data, err := os.ReadFile(c.CA)
	if err != nil {
		return tls.Certificate{}, nil, nil, err
	}
	devices := x509.NewCertPool()
	if !devices.AppendCertsFromPEM(data) {
		return tls.Certificate{}, nil, nil, errors.New("invalid device CA")
	}
	pins, err := profile.ParsePinList(c.PeerPin)
	if err != nil {
		return tls.Certificate{}, nil, nil, err
	}
	v, err := door.NewVerifier(devices, pins)
	if err != nil {
		return tls.Certificate{}, nil, nil, err
	}
	web, err := doorWebsite(c, site)
	if err != nil {
		return tls.Certificate{}, nil, nil, err
	}
	return site, v, web, nil
}

// doorClientTLS is a browser-like QUIC client configuration: the website
// certificate as the only trust anchor, the server's name or address (an
// address sends no server name), h3, and no client certificate.
func doorClientTLS(c CarrierConfig) (*tls.Config, tls.Certificate, error) {
	device, site, err := tb.LoadDoorClientCredentials(c.Cert, c.Key, c.CA)
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, ServerName: c.ServerName, RootCAs: site, NextProtos: []string{"h3"}}, device, nil
}

// doorQUICConnector is carrierConnectorWithUpdate for disguised QUIC and
// HTTP/3 carriers.
func doorQUICConnector(cfg Config) (func(context.Context) (*carrierInstance, error), error) {
	c := cfg.Interface.Carrier
	backend := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(cfg.Interface.ListenPort)))
	if c.Role == "server" {
		site, v, web, err := doorServerParts(c)
		if err != nil {
			return nil, err
		}
		return func(ctx context.Context) (*carrierInstance, error) {
			if c.Mode == "quic" {
				s, err := qb.ListenServerDoor(c.Listen, backend, site, v, web)
				if err != nil {
					return nil, err
				}
				return servedInstance(&carrierInstance{stop: onceStop(s.Close), drops: s.OversizeDrops}, func() error { return s.Serve(ctx) }, nil), nil
			}
			s, err := qb.ListenMASQUEServerDoor(c.Listen, backend, site, v, web, true)
			if err != nil {
				return nil, err
			}
			return servedInstance(&carrierInstance{stop: onceStop(s.Close), drops: s.OversizeDrops, http3Receive: s.ReceiveStats}, func() error { return s.Serve(ctx) }, nil), nil
		}, nil
	}
	t, device, err := doorClientTLS(c)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) (*carrierInstance, error) {
		dialCtx, stopDial := context.WithTimeout(ctx, carrierDialTimeout)
		defer stopDial()
		if c.Mode == "quic" {
			cl, err := qb.DialClientDoor(dialCtx, c.Listen, c.Remote, t.Clone(), device)
			if err != nil {
				return nil, err
			}
			if err := cl.PinLocalSender(backend); err != nil {
				_ = cl.Close()
				return nil, err
			}
			return servedInstance(&carrierInstance{stop: onceStop(cl.Close), drops: cl.OversizeDrops, traffic: cl.Connected}, func() error { return cl.Serve(ctx) }, cl.LastError), nil
		}
		cl, err := qb.DialMASQUEClientDoor(dialCtx, c.Listen, c.Remote, c.Target, t.Clone(), device, true)
		if err != nil {
			return nil, err
		}
		if err := cl.PinLocalSender(backend); err != nil {
			_ = cl.Close()
			return nil, err
		}
		return servedInstance(&carrierInstance{stop: onceStop(cl.Close), drops: cl.OversizeDrops, traffic: cl.Connected, http3Receive: cl.ReceiveStats}, func() error { return cl.Serve(ctx) }, cl.LastError), nil
	}, nil
}

// doorTLSListenerConfig adds the website to a TLS carrier listener.
func doorTLSListenerConfig(c CarrierConfig, lc tb.ListenerConfig) (tb.ListenerConfig, error) {
	site, err := qb.LoadTLSKeyPair(c.Cert, c.Key)
	if err != nil {
		return lc, err
	}
	web, err := doorWebsite(c, site)
	if err != nil {
		return lc, err
	}
	lc.Certificate = site
	lc.Door = &tb.DoorConfig{Site: web}
	return lc, nil
}
