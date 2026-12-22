// SPDX-License-Identifier: Apache-2.0

package quicbridge

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"chimera.dev/door"
	quic "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// Door mode: both QUIC carriers look like an HTTP/3 website. The server
// shows its website certificate, speaks h3, and asks nobody for a client
// certificate. A device proves itself after the handshake with a proof bound
// to this QUIC connection's TLS session (package door):
//
//   - HTTP/3 (MASQUE): in the Authorization header of its CONNECT-UDP request.
//     Every other request, and a CONNECT without a valid proof, is answered by
//     the website.
//   - Raw QUIC: in a DATAGRAM, repeated until the server acknowledges it.
//     Meanwhile, and for every visitor, the connection is an ordinary HTTP/3
//     website connection.

const doorALPN = http3.NextProtoH3

const (
	doorKnockInterval = 300 * time.Millisecond
	doorKnockTimeout  = 8 * time.Second
	// A visitor's datagrams are checked a bounded number of times.
	doorMaxKnockChecks = 16
)

func doorServerTLS(site tls.Certificate) (*tls.Config, error) {
	if len(site.Certificate) == 0 || site.PrivateKey == nil {
		return nil, errors.New("door mode needs the website certificate and key")
	}
	return &tls.Config{Certificates: []tls.Certificate{site}, MinVersion: tls.VersionTLS13, NextProtos: []string{doorALPN}}, nil
}

// checkDoorClientTLS accepts a browser-like client configuration: the
// website certificate as the only trust anchor, a server name (an IP address
// means no SNI), h3, and no client certificate in the handshake.
func checkDoorClientTLS(c *tls.Config) error {
	if c == nil || c.InsecureSkipVerify || c.ServerName == "" || c.RootCAs == nil || len(c.Certificates) != 0 || c.GetClientCertificate != nil {
		return errors.New("door client needs the website certificate, a server name and no client certificate")
	}
	if c.MinVersion < tls.VersionTLS13 || len(c.NextProtos) != 1 || c.NextProtos[0] != doorALPN {
		return errors.New("door client needs TLS 1.3 and h3")
	}
	return nil
}

// ---------------------------------------------------------------- HTTP/3

// ListenMASQUEServerDoor is the HTTP/3 carrier disguised as a website.
func ListenMASQUEServerDoor(listenAddr, targetAddr string, site tls.Certificate, verifier *door.Verifier, website http.Handler, large bool) (*MASQUEServer, error) {
	if verifier == nil || website == nil {
		return nil, errors.New("door mode needs a device verifier and a website")
	}
	t, err := doorServerTLS(site)
	if err != nil {
		return nil, err
	}
	target, err := loopbackAddress(targetAddr)
	if err != nil {
		return nil, err
	}
	socket, err := net.ListenPacket("udp", listenAddr)
	if err != nil {
		return nil, err
	}
	s := &MASQUEServer{socket: socket, target: target, largePackets: large, activeByIdentity: make(map[[32]byte]int), door: verifier, site: website}
	s.server = &http3.Server{
		TLSConfig:       t,
		EnableDatagrams: true,
		QUICConfig:      &quic.Config{EnableDatagrams: true, KeepAlivePeriod: 2 * time.Second, MaxIdleTimeout: 9 * time.Second, HandshakeIdleTimeout: 8 * time.Second},
		Handler:         http.HandlerFunc(s.handle),
		ConnContext: func(ctx context.Context, conn *quic.Conn) context.Context {
			return context.WithValue(ctx, masqueConnKey{}, conn)
		},
	}
	return s, nil
}

// doorDevice returns the device behind an admitted CONNECT-UDP request.
func (s *MASQUEServer) doorDevice(r *http.Request) (*x509.Certificate, [32]byte, bool) {
	var none [32]byte
	if !s.tunnelRequest(r) {
		return nil, none, false
	}
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(tok) > base64.RawURLEncoding.EncodedLen(door.MaxProof) {
		return nil, none, false
	}
	proof, err := base64.RawURLEncoding.DecodeString(tok)
	if err != nil {
		return nil, none, false
	}
	conn, ok := r.Context().Value(masqueConnKey{}).(*quic.Conn)
	if !ok || conn == nil {
		return nil, none, false
	}
	ekm, err := door.Exporter(conn.ConnectionState().TLS)
	if err != nil {
		return nil, none, false
	}
	leaf, pin, err := s.door.Check(proof, ekm, door.PurposeHTTP3, time.Now())
	return leaf, pin, err == nil
}

func doorAuthorization(conn *quic.Conn, device tls.Certificate) (string, error) {
	ekm, err := connExporter(conn)
	if err != nil {
		return "", err
	}
	proof, err := door.Prove(device, ekm, door.PurposeHTTP3)
	if err != nil {
		return "", err
	}
	return "Bearer " + base64.RawURLEncoding.EncodeToString(proof), nil
}

// DialMASQUEClientDoor connects to a disguised HTTP/3 carrier: siteTLS
// trusts only the website certificate, device signs the CONNECT proof.
func DialMASQUEClientDoor(ctx context.Context, localAddr, remoteAddr, targetAddr string, siteTLS *tls.Config, device tls.Certificate, large bool) (*MASQUEClient, error) {
	if err := checkDoorClientTLS(siteTLS); err != nil {
		return nil, err
	}
	if len(device.Certificate) == 0 || device.PrivateKey == nil {
		return nil, errors.New("door client needs the device credential")
	}
	localAddrResolved, err := loopbackAddress(localAddr)
	if err != nil {
		return nil, err
	}
	target, err := loopbackAddress(targetAddr)
	if err != nil {
		return nil, err
	}
	socket, err := net.ListenUDP("udp", localAddrResolved)
	if err != nil {
		return nil, err
	}
	dev := device
	qconn, str, err := masqueConnectMode(ctx, remoteAddr, target, siteTLS, &dev, large, false)
	if err != nil {
		_ = socket.Close()
		return nil, err
	}
	return &MASQUEClient{local: socket, conn: qconn, stream: str, remoteAddr: remoteAddr, targetAddr: targetAddr, tlsConf: siteTLS.Clone(), device: &dev, largePackets: large}, nil
}

// ---------------------------------------------------------------- raw QUIC

type doorRaw struct {
	verifier *door.Verifier
	website  *http3.Server
}

// doorKnock is an admitted device's proof datagram and its acknowledgement.
type doorKnock struct{ proof, ack []byte }

func (k *doorKnock) repeated(p []byte) bool { return k != nil && bytes.Equal(p, k.proof) }

// ListenServerDoor is the raw QUIC carrier disguised as an HTTP/3 website.
func ListenServerDoor(listenAddr, upstreamAddr string, site tls.Certificate, verifier *door.Verifier, website http.Handler) (*Server, error) {
	if verifier == nil || website == nil {
		return nil, errors.New("door mode needs a device verifier and a website")
	}
	t, err := doorServerTLS(site)
	if err != nil {
		return nil, err
	}
	upstream, err := loopbackAddress(upstreamAddr)
	if err != nil {
		return nil, err
	}
	q := quicOptionsFor(true)
	q.MaxIncomingStreams = 100 // a visitor's HTTP/3 requests
	listener, err := quic.ListenAddr(listenAddr, t, q)
	if err != nil {
		return nil, err
	}
	return &Server{listener: listener, upstream: upstream, activeByIdentity: make(map[[32]byte]int),
		door: &doorRaw{verifier: verifier, website: &http3.Server{Handler: website}}}, nil
}

// serveDoor treats every connection as a website visit until a valid knock
// arrives; then the website stops taking requests on it and the tunnel runs.
func (s *Server) serveDoor(ctx context.Context, c *quic.Conn) {
	web, err := s.door.website.NewRawServerConn(c)
	if err != nil {
		_ = c.CloseWithError(0, "")
		return
	}
	visit, stopVisit := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for {
			str, err := c.AcceptStream(visit)
			if err != nil {
				return
			}
			go web.HandleRequestStream(str)
		}
	}()
	go func() {
		defer wg.Done()
		for {
			str, err := c.AcceptUniStream(visit)
			if err != nil {
				return
			}
			go web.HandleUnidirectionalStream(str)
		}
	}()
	leaf, pin, knock := s.awaitKnock(ctx, c)
	stopVisit()
	wg.Wait()
	if knock == nil {
		return // a visitor; the connection has ended
	}
	if !s.claim(pin) {
		_ = c.CloseWithError(0, "")
		return
	}
	defer s.release(pin)
	if err := c.SendDatagram(knock.ack); err != nil {
		_ = c.CloseWithError(0, "")
		return
	}
	s.serveSession(ctx, c, leaf, knock)
}

// awaitKnock reads datagrams until one is a valid device proof, or the
// connection ends.
func (s *Server) awaitKnock(ctx context.Context, c *quic.Conn) (*x509.Certificate, [32]byte, *doorKnock) {
	var none [32]byte
	ekm, err := door.Exporter(c.ConnectionState().TLS)
	if err != nil {
		return nil, none, nil
	}
	checks := 0
	for {
		p, err := c.ReceiveDatagram(ctx)
		if err != nil {
			return nil, none, nil
		}
		if checks >= doorMaxKnockChecks || len(p) < 64 {
			continue
		}
		checks++
		if leaf, pin, err := s.door.verifier.Check(p, ekm, door.PurposeQUIC, time.Now()); err == nil {
			return leaf, pin, &doorKnock{proof: bytes.Clone(p), ack: door.Ack(ekm)}
		}
	}
}

// doorControlStream reports whether a received unidirectional stream is the
// website's HTTP/3 control stream (the server's first one, ID 3), which a
// device ignores.
func doorControlStream(c *quic.Conn, id quic.StreamID) bool {
	return id == 3 && c.ConnectionState().TLS.NegotiatedProtocol == doorALPN
}

// repeatedAck reports whether a datagram is a repeated acknowledgement of
// the device's knock, which is not a packet.
func repeatedAck(c *quic.Conn, p []byte) bool {
	if len(p) != 16 || c.ConnectionState().TLS.NegotiatedProtocol != doorALPN {
		return false
	}
	ekm, err := connExporter(c)
	return err == nil && bytes.Equal(p, door.Ack(ekm))
}

// knock proves the device on a fresh connection and waits for the server's
// acknowledgement, resending the proof in case a datagram was lost.
func knock(ctx context.Context, c *quic.Conn, device tls.Certificate) error {
	ekm, err := connExporter(c)
	if err != nil {
		return err
	}
	proof, err := door.Prove(device, ekm, door.PurposeQUIC)
	if err != nil {
		return err
	}
	ack := door.Ack(ekm)
	ctx, cancel := context.WithTimeout(ctx, doorKnockTimeout)
	defer cancel()
	for ctx.Err() == nil {
		if err := c.SendDatagram(proof); err != nil {
			return err
		}
		wait, stop := context.WithTimeout(ctx, doorKnockInterval)
		p, err := c.ReceiveDatagram(wait)
		stop()
		if err == nil && bytes.Equal(p, ack) {
			return nil
		}
		if err != nil && c.Context().Err() != nil {
			return err
		}
	}
	return errors.New("door: the server did not admit this device")
}

// DialClientDoor connects to a disguised raw QUIC carrier.
func DialClientDoor(ctx context.Context, localAddr, remoteAddr string, siteTLS *tls.Config, device tls.Certificate) (*Client, error) {
	if err := checkDoorClientTLS(siteTLS); err != nil {
		return nil, err
	}
	if len(device.Certificate) == 0 || device.PrivateKey == nil {
		return nil, errors.New("door client needs the device credential")
	}
	listen, err := loopbackAddress(localAddr)
	if err != nil {
		return nil, err
	}
	local, err := net.ListenUDP("udp", listen)
	if err != nil {
		return nil, err
	}
	dev := device
	c := &Client{local: local, remoteAddr: remoteAddr, tlsConf: siteTLS.Clone(), device: &dev}
	conn, err := c.dial(ctx)
	if err != nil {
		_ = local.Close()
		return nil, err
	}
	c.conn = conn
	return c, nil
}

// dial opens a carrier connection. In door mode it uses Chrome's
// handshake (browser_hello.go) and knocks.
func (c *Client) dial(ctx context.Context) (*quic.Conn, error) {
	if c.device == nil {
		return quic.DialAddr(ctx, c.remoteAddr, c.tlsConf, quicOptionsFor(largeMode(c.tlsConf)))
	}
	conn, err := dialBrowser(ctx, c.remoteAddr, c.tlsConf, quicOptionsFor(largeMode(c.tlsConf)))
	if err != nil {
		return nil, err
	}
	if err := knock(ctx, conn, *c.device); err != nil {
		_ = conn.CloseWithError(0, "")
		return nil, err
	}
	return conn, nil
}
