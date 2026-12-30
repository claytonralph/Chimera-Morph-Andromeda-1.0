// SPDX-License-Identifier: Apache-2.0

package tlsbridge

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/door"
	utls "github.com/refraction-networking/utls"
)

// Door mode: the listener is a website to everyone. It shows its website
// certificate, offers h2 and http/1.1 like any web server, and asks nobody
// for a client certificate. A device then sends a knock carrying a proof
// bound to this TLS session (package door); anything else, including a knock
// replayed from another session, is handed to the website untouched.

// DoorConfig configures a disguised listener.
type DoorConfig struct {
	// Site serves visitors that are not devices: browsers, crawlers, probers.
	Site http.Handler
	// MaxVisitors bounds concurrent handshakes and website connections
	// (default 256).
	MaxVisitors int
	// MaxSessions bounds the device sessions relayed at once (default 64,
	// one per enrolled device). Each session gets its own loopback UDP
	// socket, so WireGuard sees every device at its own address and its
	// replies reach the right one. A device holds at most
	// maxSessionsPerDevice; its newest session wins.
	MaxSessions int
}

const (
	defaultMaxVisitors = 256
	defaultMaxSessions = 64
	// A device reconnecting (new network, Autopilot race or standby check)
	// briefly holds more than one session; beyond this its oldest goes.
	maxSessionsPerDevice = 4
	// A device knocks immediately; a visitor that sends nothing gets the
	// same patience as the website gives a slow request header.
	doorKnockTimeout = 20 * time.Second
)

// websiteALPN is what a web server offers, and what a device offers too.
var websiteALPN = []string{"h2", "http/1.1"}

type doorServer struct {
	tls         *tls.Config
	verifier    *door.Verifier
	site        *http.Server
	maxVisitors int
	visitorsMu  sync.Mutex
	visitors    *visitorListener
	sessions    *doorSessions
}

func newDoorServer(cfg ListenerConfig) (*doorServer, error) {
	if cfg.Door.Site == nil {
		return nil, errors.New("tlsbridge: door mode needs a website")
	}
	max := cfg.Door.MaxVisitors
	if max == 0 {
		max = defaultMaxVisitors
	}
	if max < 1 || max > 1024 {
		return nil, errors.New("tlsbridge: door visitors must be 1 to 1024")
	}
	sessions := cfg.Door.MaxSessions
	if sessions == 0 {
		sessions = defaultMaxSessions
	}
	if sessions < 1 || sessions > 1024 {
		return nil, errors.New("tlsbridge: door sessions must be 1 to 1024")
	}
	v, err := door.NewVerifier(cfg.Roots, cfg.Pins)
	if err != nil {
		return nil, err
	}
	return &doorServer{
		tls:         &tls.Config{Certificates: []tls.Certificate{cfg.Certificate}, MinVersion: tls.VersionTLS12, NextProtos: websiteALPN},
		verifier:    v,
		site:        door.NewSiteServer(cfg.Door.Site),
		maxVisitors: max,
		sessions:    &doorSessions{max: sessions, byDevice: map[[32]byte][]*doorSession{}},
	}, nil
}

// doorSessions tracks the device sessions sharing a door listener.
type doorSessions struct {
	mu       sync.Mutex
	max      int
	total    int
	byDevice map[[32]byte][]*doorSession // oldest first
}

type doorSession struct{ end context.CancelFunc }

// claim admits one more session for device, ending the device's oldest
// session when it already holds maxSessionsPerDevice (or when the listener
// is full and the device holds any). end stops the new session if it is
// ever evicted. release must be called once the session is over.
func (d *doorSessions) claim(device [32]byte, end context.CancelFunc) (release func(), err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	mine := d.byDevice[device]
	if len(mine) >= maxSessionsPerDevice || (d.total >= d.max && len(mine) > 0) {
		mine[0].end()
		mine = mine[1:]
		d.total--
	}
	if d.total >= d.max {
		d.byDevice[device] = mine
		return nil, ErrEndpointBusy
	}
	s := &doorSession{end: end}
	d.byDevice[device] = append(mine, s)
	d.total++
	return func() { d.release(device, s) }, nil
}

func (d *doorSessions) release(device [32]byte, s *doorSession) {
	d.mu.Lock()
	defer d.mu.Unlock()
	mine := d.byDevice[device]
	for i, x := range mine {
		if x == s {
			d.byDevice[device] = append(mine[:i:i], mine[i+1:]...)
			d.total--
			break
		}
	}
	if len(d.byDevice[device]) == 0 {
		delete(d.byDevice, device)
	}
}

func (d *doorSessions) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.total
}

// dialSessionUDP opens a session's own loopback UDP socket to the backend.
func dialSessionUDP(ctx context.Context, peer net.UDPAddr) (*net.UDPConn, error) {
	if !peer.IP.IsLoopback() || peer.Port <= 0 {
		return nil, errors.New("tlsbridge: loopback backend required")
	}
	network, local := "udp4", net.IPv4(127, 0, 0, 1)
	if peer.IP.To4() == nil {
		network, local = "udp6", net.IPv6loopback
	}
	d := net.Dialer{LocalAddr: &net.UDPAddr{IP: local}, Control: exclusiveUDPControl}
	c, err := d.DialContext(ctx, network, peer.String())
	if err != nil {
		return nil, err
	}
	return c.(*net.UDPConn), nil
}

// start runs the website for the lifetime of one Serve call.
func (d *doorServer) start(addr net.Addr) (stop func()) {
	vl := &visitorListener{conns: make(chan net.Conn), done: make(chan struct{}), addr: addr}
	d.visitorsMu.Lock()
	d.visitors = vl
	d.visitorsMu.Unlock()
	served := make(chan struct{})
	go func() { defer close(served); _ = d.site.Serve(vl) }()
	return func() {
		_ = d.site.Close()
		_ = vl.Close()
		<-served
	}
}

// open completes the website handshake and reads the knock. It returns the
// TLS connection and the device's pin only for an admitted device; every
// other visitor has been served the website by the time it returns.
func (d *doorServer) open(ctx context.Context, raw net.Conn, l *Listener) (*tls.Conn, [32]byte, bool) {
	var none [32]byte
	tc := tls.Server(raw, d.tls)
	hctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	err := tc.HandshakeContext(hctx)
	cancel()
	if err != nil {
		answerPlainHTTP(err)
		l.authFailed.Add(1)
		return nil, none, false
	}
	if err := tc.SetReadDeadline(time.Now().Add(doorKnockTimeout)); err != nil {
		return nil, none, false
	}
	consumed, proof, err := door.ReadKnock(tc)
	if err == nil && proof != nil {
		if ekm, e := door.Exporter(tc.ConnectionState()); e == nil {
			if _, pin, e := d.verifier.Check(proof, ekm, door.PurposeTLS, time.Now()); e == nil {
				return tc, pin, true
			}
		}
	}
	l.visitors.Add(1)
	if len(consumed) == 0 {
		return nil, none, false // said nothing before the timeout or hung up
	}
	_ = tc.SetReadDeadline(time.Time{})
	d.visit(ctx, tc, consumed)
	return nil, none, false
}

// visit hands a decrypted connection to the website, replaying the bytes
// already read, and waits until the website is done with it, so visitors
// stay within the listener's slots.
func (d *doorServer) visit(ctx context.Context, tc *tls.Conn, consumed []byte) {
	d.visitorsMu.Lock()
	vl := d.visitors
	d.visitorsMu.Unlock()
	if vl == nil {
		_ = tc.Close()
		return
	}
	vc := &visitorConn{Conn: tc, prefix: consumed, closed: make(chan struct{})}
	select {
	case vl.conns <- vc:
	case <-vl.done:
		_ = tc.Close()
		return
	case <-ctx.Done():
		_ = tc.Close()
		return
	}
	select {
	case <-vc.closed:
	case <-ctx.Done():
		_ = vc.Close()
	}
}

// answerPlainHTTP answers plain HTTP sent to the TLS port exactly as Go's
// own HTTPS server does, which is what the website is.
func answerPlainHTTP(err error) {
	re, ok := err.(tls.RecordHeaderError)
	if !ok || re.Conn == nil {
		return
	}
	switch string(re.RecordHeader[:]) {
	case "GET /", "HEAD ", "POST ", "PUT /", "OPTIO":
		_ = re.Conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_, _ = io.WriteString(re.Conn, "HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n")
	}
}

// acceptDoor finishes a session for a device whose proof checked out.
func acceptDoor(ctx context.Context, raw net.Conn, tc *tls.Conn, admit func(context.Context) error, readIdle time.Duration, padded bool) (*Session, error) {
	if ctx == nil {
		raw.Close()
		return nil, errors.New("tlsbridge: session context required")
	}
	ctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	return establish(ctx, raw, tc, true, admit, readIdle, padded, standardPolicy(tc, true))
}

// DoorHello is the browser whose TLS handshake a device reproduces byte for
// byte (cipher suites, extensions and their order, GREASE, key shares,
// ALPN), so the connection's fingerprint is that browser's, not Go's.
var DoorHello = utls.HelloChrome_133

// dialDoor connects to a disguised listener the way a browser would (no
// client certificate; no SNI when serverName is an IP address), with
// Chrome's handshake, checks the website certificate against site, then
// knocks with a proof signed by the device credential.
func dialDoor(ctx context.Context, address, serverName string, device tls.Certificate, site *x509.CertPool, padded bool) (*Session, error) {
	if ctx == nil {
		return nil, errors.New("tlsbridge: session context required")
	}
	if strings.TrimSpace(serverName) == "" || site == nil {
		return nil, errors.New("tlsbridge: server name and website certificate required")
	}
	owned, err := cloneTLSCertificate(device)
	if err != nil {
		return nil, err
	}
	// The browser profile decides the ClientHello (ALPN included); the
	// configuration decides what the device trusts: only the website
	// certificate, checked against the server's name or address.
	c := &utls.Config{ServerName: serverName, RootCAs: site.Clone(), MinVersion: utls.VersionTLS12, NextProtos: websiteALPN}
	ctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	raw, err := (&net.Dialer{Control: door.OutsideControl}).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	tc := utls.UClient(raw, c, DoorHello)
	if err := tc.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	st := tc.ConnectionState()
	if !st.HandshakeComplete || len(st.VerifiedChains) == 0 || st.Version != utls.VersionTLS13 {
		raw.Close()
		return nil, errors.New("tlsbridge: a verified TLS 1.3 session is required")
	}
	// Chrome's ClientHello offers TLS 1.2 renegotiation, so uTLS withholds
	// the exporter. TLS 1.3 has no renegotiation; with 1.3 confirmed the
	// setting no longer means anything and the exporter is sound. (The
	// connection keeps the caller's Config, and nothing else reads it now.)
	c.Renegotiation = utls.RenegotiateNever
	st = tc.ConnectionState()
	ekm, err := door.ExporterFrom(st.HandshakeComplete, st.Version, st.ExportKeyingMaterial)
	if err != nil {
		raw.Close()
		return nil, err
	}
	proof, err := door.Prove(owned, ekm, door.PurposeTLS)
	if err != nil {
		raw.Close()
		return nil, err
	}
	deadline, _ := ctx.Deadline()
	if err := raw.SetDeadline(deadline); err != nil {
		raw.Close()
		return nil, err
	}
	if err := door.WriteKnock(tc, proof); err != nil {
		raw.Close()
		return nil, err
	}
	return establish(ctx, raw, tc, false, nil, 0, padded, func() error {
		if tc.ConnectionState().Version != utls.VersionTLS13 {
			return errors.New("tlsbridge: TLS 1.3 required")
		}
		return nil
	})
}

// visitorListener feeds handed-over connections to the website server.
type visitorListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
	addr  net.Addr
}

func (v *visitorListener) Accept() (net.Conn, error) {
	select {
	case c := <-v.conns:
		return c, nil
	case <-v.done:
		return nil, net.ErrClosed
	}
}
func (v *visitorListener) Close() error   { v.once.Do(func() { close(v.done) }); return nil }
func (v *visitorListener) Addr() net.Addr { return v.addr }

// visitorConn replays the bytes read while looking for a knock.
type visitorConn struct {
	net.Conn
	prefix []byte
	once   sync.Once
	closed chan struct{}
}

func (c *visitorConn) Read(b []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(b, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(b)
}

func (c *visitorConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.closed) })
	return err
}

// LoadDoorClientCredentials loads a device credential and the website
// certificate a disguised server shows, which becomes the device's only
// trust anchor for that server.
func LoadDoorClientCredentials(certPath, keyPath, sitePath string) (tls.Certificate, *x509.CertPool, error) {
	key, err := readCredential(keyPath, true)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	defer clear(key)
	cert, err := readCredential(certPath, false)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	if err := validateLocalCredentialPEM(cert, key); err != nil {
		return tls.Certificate{}, nil, err
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return tls.Certificate{}, nil, errors.New("tlsbridge: invalid certificate or key pair")
	}
	site, err := readCredential(sitePath, false)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	block, rest := pem.Decode(bytes.TrimSpace(site))
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return tls.Certificate{}, nil, errors.New("tlsbridge: invalid website certificate")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil || leaf.IsCA {
		return tls.Certificate{}, nil, errors.New("tlsbridge: invalid website certificate")
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return pair, pool, nil
}
