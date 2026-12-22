// SPDX-License-Identifier: Apache-2.0

package quicbridge

// Browser QUIC handshake. quic-go builds its TLS handshake with crypto/tls,
// whose ClientHello is Go's and easy to tell from a browser's. A device's
// door carriers (the website disguise, raw QUIC and HTTP/3) instead send
// Chrome's QUIC ClientHello, built with uTLS:
// TLS 1.3 only, the three TLS 1.3 cipher suites and no GREASE, Chrome's
// twelve extensions in a random order like Chrome's (a GREASE ECH offer,
// ALPS, Brotli certificate compression, an empty Trust Anchor IDs list, the
// X25519MLKEM768 and X25519 key shares), its signature algorithms, a GREASE
// transport parameter, an 8-byte first destination connection ID, no source
// connection ID and 1250-byte Initial packets. Its JA4 is Chrome's
// (q13d0312h3_55b375c5d22e_178839b6cec1; see browser_hello_test.go).
//
// The hook (quic.SetClientTLS) comes from tools/prepare_quic.py, which adds
// it to a verified copy of quic-go at build time. It applies only to a
// dial whose context carries a browserHello; every other QUIC client, and
// every server, uses crypto/tls as before.
//
// The older client-certificate carriers keep crypto/tls: they announce
// themselves anyway (their own ALPN, a client certificate), and they accept
// Ed25519 server certificates, which Chrome's signature algorithms (and so
// this handshake) do not cover.
//
// Residual differences: transport parameter values (flow-control windows,
// idle timeout) are quic-go's, because they must describe what quic-go
// enforces; sessions are not resumed; and later packets are quic-go's.

import (
	"context"
	"crypto/tls"
	"errors"
	mrand "math/rand/v2"
	"sync"

	"chimera.dev/door"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/quicvarint"
	utls "github.com/refraction-networking/utls"
)

const (
	// browserInitialPacketSize is Chrome's Initial datagram size.
	browserInitialPacketSize = 1250
	// browserConnectionIDLength is the length of Chrome's first destination
	// connection ID. Its source connection ID is empty, as quic-go's is for
	// a single-use dial (quic.DialAddr).
	browserConnectionIDLength = 8
	// trustAnchorsExtension is Trust Anchor IDs (draft), which Chrome sends
	// with an empty list.
	trustAnchorsExtension = 0xca34
	// transportParametersExtension is quic_transport_parameters (RFC 9001).
	transportParametersExtension = 57
)

var installBrowserHello = sync.OnceValue(func() error {
	quic.SetClientTLS(func(c *tls.QUICConfig) quic.ClientTLSConn { return &deferredTLS{config: c} })
	return quic.SetInitialConnectionIDLength(browserConnectionIDLength)
})

// browserHello marks a dial context for Chrome's handshake and keeps the
// uTLS connection, whose keying-material exporter the door proof needs
// (a crypto/tls ConnectionState copied from uTLS cannot carry one).
type browserHello struct {
	mu   sync.Mutex
	conn *utls.UQUICConn
}

type browserHelloKey struct{}

func (b *browserHello) set(c *utls.UQUICConn) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn != nil {
		return errors.New("quicbridge: one browser handshake per dial")
	}
	b.conn = c
	return nil
}

// exporter is the door exporter of the finished handshake.
func (b *browserHello) exporter() ([]byte, error) {
	b.mu.Lock()
	c := b.conn
	b.mu.Unlock()
	if c == nil {
		return nil, errors.New("quicbridge: no browser handshake")
	}
	st := c.ConnectionState()
	return door.ExporterFrom(st.HandshakeComplete, st.Version, st.ExportKeyingMaterial)
}

// browserExporters holds the door exporter of each live connection dialed
// with Chrome's handshake. Such a connection must never fall back to
// door.Exporter: crypto/tls's ConnectionState copied from uTLS has no
// exporter, and calling its ExportKeyingMaterial panics.
var browserExporters sync.Map // *quic.Conn -> browserExporter

type browserExporter struct {
	ekm []byte
	err error
}

// dialBrowser dials like quic.DialAddr, with Chrome's QUIC handshake.
func dialBrowser(ctx context.Context, addr string, tlsConf *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
	if err := installBrowserHello(); err != nil {
		return nil, err
	}
	hello := &browserHello{}
	cfg = cfg.Clone()
	cfg.InitialPacketSize = browserInitialPacketSize
	conn, err := quic.DialAddr(context.WithValue(ctx, browserHelloKey{}, hello), addr, tlsConf, cfg)
	if err != nil {
		return nil, err
	}
	// The handshake is complete once DialAddr returns. A pinned carrier
	// has no use for the exporter, so failing to get one is not an error
	// here; a door carrier gets the error from connExporter.
	ekm, err := hello.exporter()
	browserExporters.Store(conn, browserExporter{ekm: ekm, err: err})
	context.AfterFunc(conn.Context(), func() { browserExporters.Delete(conn) })
	return conn, nil
}

// connExporter is the door exporter of a connection, whichever TLS stack
// carried its handshake.
func connExporter(c *quic.Conn) ([]byte, error) {
	if e, ok := browserExporters.Load(c); ok {
		b := e.(browserExporter)
		return b.ekm, b.err
	}
	return door.Exporter(c.ConnectionState().TLS)
}

// deferredTLS is what the hook gives quic-go. quic-go creates it before the
// handshake and passes the dial context only to Start, so the choice
// between Chrome's handshake and crypto/tls is made there.
type deferredTLS struct {
	config *tls.QUICConfig
	params []byte

	mu   sync.Mutex
	conn quic.ClientTLSConn
}

func (d *deferredTLS) current() quic.ClientTLSConn {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.conn
}

func (d *deferredTLS) Start(ctx context.Context) error {
	if d.current() != nil {
		return errors.New("quicbridge: TLS handshake already started")
	}
	var conn quic.ClientTLSConn
	if hello, ok := ctx.Value(browserHelloKey{}).(*browserHello); ok && hello != nil {
		b, err := newBrowserTLS(d.config, d.params)
		if err != nil {
			return err
		}
		if err := hello.set(b.conn); err != nil {
			return err
		}
		conn = b
	} else {
		c := tls.QUICClient(d.config)
		c.SetTransportParameters(d.params)
		conn = c
	}
	d.mu.Lock()
	d.conn = conn
	d.mu.Unlock()
	return conn.Start(ctx)
}

func (d *deferredTLS) NextEvent() tls.QUICEvent {
	if c := d.current(); c != nil {
		return c.NextEvent()
	}
	return tls.QUICEvent{Kind: tls.QUICNoEvent}
}

func (d *deferredTLS) HandleData(level tls.QUICEncryptionLevel, data []byte) error {
	if c := d.current(); c != nil {
		return c.HandleData(level, data)
	}
	return errors.New("quicbridge: TLS handshake not started")
}

func (d *deferredTLS) SetTransportParameters(params []byte) {
	if c := d.current(); c != nil {
		c.SetTransportParameters(params)
		return
	}
	d.params = append([]byte{}, params...)
}

func (d *deferredTLS) SendSessionTicket(opts tls.QUICSessionTicketOptions) error {
	if c := d.current(); c != nil {
		return c.SendSessionTicket(opts)
	}
	return errors.New("quicbridge: TLS handshake not started")
}

func (d *deferredTLS) StoreSession(s *tls.SessionState) error {
	if c := d.current(); c != nil {
		return c.StoreSession(s)
	}
	return nil
}

func (d *deferredTLS) ConnectionState() tls.ConnectionState {
	if c := d.current(); c != nil {
		return c.ConnectionState()
	}
	return tls.ConnectionState{}
}

func (d *deferredTLS) Close() error {
	if c := d.current(); c != nil {
		return c.Close()
	}
	return nil
}

// browserTLS adapts uTLS's QUIC connection to the crypto/tls one.
type browserTLS struct {
	conn *utls.UQUICConn

	mu  sync.Mutex
	err error
}

func newBrowserTLS(c *tls.QUICConfig, params []byte) (*browserTLS, error) {
	config, err := browserConfig(c.TLSConfig)
	if err != nil {
		return nil, err
	}
	// Sessions are not kept (a resumed session would need uTLS's session
	// types), so session events stay off and nothing is cached.
	conn := utls.UQUICClient(&utls.QUICConfig{TLSConfig: config}, utls.HelloCustom)
	spec := chromeQUICSpec(config.NextProtos, browserTransportParameters(params))
	if err := conn.ApplyPreset(&spec); err != nil {
		return nil, err
	}
	conn.SetTransportParameters(params)
	return &browserTLS{conn: conn}, nil
}

func (b *browserTLS) fail(err error) {
	b.mu.Lock()
	if b.err == nil {
		b.err = err
	}
	b.mu.Unlock()
}

func (b *browserTLS) failed() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.err
}

func (b *browserTLS) Start(ctx context.Context) error { return b.conn.Start(ctx) }

func (b *browserTLS) NextEvent() tls.QUICEvent {
	ev := b.conn.NextEvent()
	out := tls.QUICEvent{Data: ev.Data, Suite: ev.Suite}
	var ok bool
	if out.Level, ok = cryptoLevel(ev.Level); !ok {
		b.fail(errors.New("quicbridge: unknown QUIC encryption level"))
		return tls.QUICEvent{Kind: tls.QUICNoEvent}
	}
	switch ev.Kind {
	case utls.QUICNoEvent:
		out.Kind = tls.QUICNoEvent
	case utls.QUICSetReadSecret:
		out.Kind = tls.QUICSetReadSecret
	case utls.QUICSetWriteSecret:
		out.Kind = tls.QUICSetWriteSecret
	case utls.QUICWriteData:
		out.Kind = tls.QUICWriteData
	case utls.QUICTransportParameters:
		out.Kind = tls.QUICTransportParameters
	case utls.QUICTransportParametersRequired:
		out.Kind = tls.QUICTransportParametersRequired
	case utls.QUICRejectedEarlyData:
		out.Kind = tls.QUICRejectedEarlyData
	case utls.QUICHandshakeDone:
		out.Kind = tls.QUICHandshakeDone
	default:
		// Session events are off; anything else is unexpected and fails
		// the handshake at the next step.
		b.fail(errors.New("quicbridge: unexpected TLS event"))
		return tls.QUICEvent{Kind: tls.QUICNoEvent}
	}
	return out
}

func (b *browserTLS) HandleData(level tls.QUICEncryptionLevel, data []byte) error {
	if err := b.failed(); err != nil {
		return err
	}
	l, ok := utlsLevel(level)
	if !ok {
		return errors.New("quicbridge: unknown QUIC encryption level")
	}
	return b.conn.HandleData(l, data)
}

func (b *browserTLS) SetTransportParameters(params []byte) { b.conn.SetTransportParameters(params) }

func (b *browserTLS) SendSessionTicket(tls.QUICSessionTicketOptions) error {
	return errors.New("quicbridge: a client sends no session tickets")
}

func (b *browserTLS) StoreSession(*tls.SessionState) error { return nil }

func (b *browserTLS) ConnectionState() tls.ConnectionState {
	return cryptoState(b.conn.ConnectionState())
}

func (b *browserTLS) Close() error { return b.conn.Close() }

func cryptoLevel(l utls.QUICEncryptionLevel) (tls.QUICEncryptionLevel, bool) {
	switch l {
	case utls.QUICEncryptionLevelInitial:
		return tls.QUICEncryptionLevelInitial, true
	case utls.QUICEncryptionLevelEarly:
		return tls.QUICEncryptionLevelEarly, true
	case utls.QUICEncryptionLevelHandshake:
		return tls.QUICEncryptionLevelHandshake, true
	case utls.QUICEncryptionLevelApplication:
		return tls.QUICEncryptionLevelApplication, true
	}
	return 0, false
}

func utlsLevel(l tls.QUICEncryptionLevel) (utls.QUICEncryptionLevel, bool) {
	switch l {
	case tls.QUICEncryptionLevelInitial:
		return utls.QUICEncryptionLevelInitial, true
	case tls.QUICEncryptionLevelEarly:
		return utls.QUICEncryptionLevelEarly, true
	case tls.QUICEncryptionLevelHandshake:
		return utls.QUICEncryptionLevelHandshake, true
	case tls.QUICEncryptionLevelApplication:
		return utls.QUICEncryptionLevelApplication, true
	}
	return 0, false
}

// cryptoState copies what crypto/tls's ConnectionState can hold. The
// exporter cannot be copied; connExporter has it.
func cryptoState(s utls.ConnectionState) tls.ConnectionState {
	return tls.ConnectionState{
		Version:                     s.Version,
		HandshakeComplete:           s.HandshakeComplete,
		DidResume:                   s.DidResume,
		CipherSuite:                 s.CipherSuite,
		NegotiatedProtocol:          s.NegotiatedProtocol,
		ServerName:                  s.ServerName,
		PeerCertificates:            s.PeerCertificates,
		VerifiedChains:              s.VerifiedChains,
		SignedCertificateTimestamps: s.SignedCertificateTimestamps,
		OCSPResponse:                s.OCSPResponse,
		TLSUnique:                   s.TLSUnique,
		ECHAccepted:                 s.ECHAccepted,
	}
}

// browserConfig carries a client configuration over to uTLS. Settings a
// carrier never uses are refused rather than dropped.
func browserConfig(c *tls.Config) (*utls.Config, error) {
	if c == nil {
		return nil, errors.New("quicbridge: TLS configuration required")
	}
	if c.GetClientCertificate != nil || c.ClientSessionCache != nil || c.EncryptedClientHelloConfigList != nil ||
		c.EncryptedClientHelloRejectionVerify != nil || (c.MaxVersion != 0 && c.MaxVersion < tls.VersionTLS13) {
		return nil, errors.New("quicbridge: TLS setting not supported by the browser handshake")
	}
	u := &utls.Config{
		Time:                  c.Time,
		RootCAs:               c.RootCAs,
		NextProtos:            append([]string{}, c.NextProtos...),
		ServerName:            c.ServerName,
		InsecureSkipVerify:    c.InsecureSkipVerify,
		VerifyPeerCertificate: c.VerifyPeerCertificate,
		KeyLogWriter:          c.KeyLogWriter,
		MinVersion:            utls.VersionTLS13,
		MaxVersion:            utls.VersionTLS13,
	}
	if verify := c.VerifyConnection; verify != nil {
		u.VerifyConnection = func(s utls.ConnectionState) error { return verify(cryptoState(s)) }
	}
	for _, cert := range c.Certificates {
		// nil means any algorithm the key supports; keep it nil.
		var schemes []utls.SignatureScheme
		for _, s := range cert.SupportedSignatureAlgorithms {
			schemes = append(schemes, utls.SignatureScheme(s))
		}
		u.Certificates = append(u.Certificates, utls.Certificate{
			Certificate:                  cert.Certificate,
			PrivateKey:                   cert.PrivateKey,
			SupportedSignatureAlgorithms: schemes,
			OCSPStaple:                   cert.OCSPStaple,
			SignedCertificateTimestamps:  cert.SignedCertificateTimestamps,
			Leaf:                         cert.Leaf,
		})
	}
	return u, nil
}

// chromeQUICSpec is Chrome's QUIC ClientHello. Chrome permutes its
// extensions on every connection, so the order is random here too.
func chromeQUICSpec(alpn []string, params []byte) utls.ClientHelloSpec {
	return utls.ClientHelloSpec{
		TLSVersMin:         utls.VersionTLS13,
		TLSVersMax:         utls.VersionTLS13,
		CipherSuites:       []uint16{utls.TLS_AES_128_GCM_SHA256, utls.TLS_AES_256_GCM_SHA384, utls.TLS_CHACHA20_POLY1305_SHA256},
		CompressionMethods: []byte{0},
		Extensions: utls.ShuffleChromeTLSExtensions([]utls.TLSExtension{
			&utls.SNIExtension{},
			&utls.ApplicationSettingsExtensionNew{SupportedProtocols: []string{"h3"}},
			utls.BoringGREASEECH(),
			&utls.UtlsCompressCertExtension{Algorithms: []utls.CertCompressionAlgo{utls.CertCompressionBrotli}},
			&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{
				utls.ECDSAWithP256AndSHA256, utls.PSSWithSHA256, utls.PKCS1WithSHA256,
				utls.ECDSAWithP384AndSHA384, utls.PSSWithSHA384, utls.PKCS1WithSHA384,
				utls.PSSWithSHA512, utls.PKCS1WithSHA512, utls.PKCS1WithSHA1,
			}},
			&utls.PSKKeyExchangeModesExtension{Modes: []uint8{utls.PskModeDHE}},
			&utls.GenericExtension{Id: transportParametersExtension, Data: params},
			&utls.KeyShareExtension{KeyShares: []utls.KeyShare{{Group: utls.X25519MLKEM768}, {Group: utls.X25519}}},
			&utls.GenericExtension{Id: trustAnchorsExtension, Data: []byte{0, 0}},
			&utls.SupportedVersionsExtension{Versions: []uint16{utls.VersionTLS13}},
			&utls.ALPNExtension{AlpnProtocols: append([]string{}, alpn...)},
			&utls.SupportedCurvesExtension{Curves: []utls.CurveID{utls.X25519MLKEM768, utls.X25519, utls.CurveP256, utls.CurveP384}},
		}),
	}
}

// browserTransportParameters is quic-go's transport parameters with their
// values unchanged (they must describe what quic-go enforces), in a random
// order and with a GREASE parameter (RFC 9000, section 18.1), as Chrome
// sends them. Parameters that do not parse are returned as they are.
func browserTransportParameters(p []byte) []byte {
	var params [][]byte
	for rest := p; len(rest) > 0; {
		_, n, err := quicvarint.Parse(rest)
		if err != nil {
			return p
		}
		l, m, err := quicvarint.Parse(rest[n:])
		if err != nil || uint64(len(rest)-n-m) < l {
			return p
		}
		end := n + m + int(l)
		params = append(params, rest[:end])
		rest = rest[end:]
	}
	// A reserved identifier, 31*N+27, with 0 to 15 bytes of random value.
	grease := quicvarint.Append(nil, 31*mrand.Uint64N(1<<16)+27)
	value := make([]byte, mrand.IntN(16))
	for i := range value {
		value[i] = byte(mrand.Uint32())
	}
	grease = append(quicvarint.Append(grease, uint64(len(value))), value...)
	params = append(params, grease)
	shuffled := make([]byte, 0, len(p)+len(grease))
	for _, i := range mrand.Perm(len(params)) {
		shuffled = append(shuffled, params[i]...)
	}
	return shuffled
}
