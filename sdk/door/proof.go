// SPDX-License-Identifier: Apache-2.0

// Package door lets a Chimera server look like an ordinary website.
//
// The server shows every visitor the same self-signed website certificate and
// asks nobody for a client certificate. Once the encrypted connection is up, a
// Chimera device proves who it is by signing a value exported from that exact
// TLS session (RFC 5705/8446 exporter) with its device key. The proof is
// useless on any other connection, so a recorded handshake replayed by a
// censor proves nothing. A visitor without a valid proof, prober or browser,
// is served the website instead and learns nothing else.
package door

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"time"
)

// Purposes separate proofs per transport, so a proof for one cannot be
// presented on another even if the exporter values ever collided.
const (
	PurposeTLS   = "tls"
	PurposeHTTP3 = "http3"
	PurposeQUIC  = "quic"
)

const (
	// ExporterLabel is the TLS exporter label of the session binding.
	ExporterLabel = "EXPORTER-chimera-door-v1"
	exporterLen   = 32
	proofVersion  = 1
	signContext   = "chimera door v1\x00"
	// MaxProof bounds an encoded proof (certificate plus signature).
	MaxProof = 4096
	// MaxPins bounds the device certificates one server admits.
	MaxPins = 64
)

var (
	ErrNotProof     = errors.New("door: not a device proof")
	ErrUnauthorised = errors.New("door: device not admitted")
)

// Exporter returns the session binding of an established TLS 1.3 connection.
func Exporter(cs tls.ConnectionState) ([]byte, error) {
	return ExporterFrom(cs.HandshakeComplete, cs.Version, cs.ExportKeyingMaterial)
}

// ExporterFrom is Exporter for TLS stacks other than crypto/tls (the
// device's browser-like client): the handshake state and its exporter.
func ExporterFrom(complete bool, version uint16, export func(label string, context []byte, length int) ([]byte, error)) ([]byte, error) {
	if !complete || version != tls.VersionTLS13 || export == nil {
		return nil, errors.New("door: TLS 1.3 session required")
	}
	return export(ExporterLabel, nil, exporterLen)
}

func signedData(purpose string, ekm []byte) []byte {
	b := make([]byte, 0, len(signContext)+len(purpose)+1+len(ekm))
	b = append(b, signContext...)
	b = append(b, purpose...)
	b = append(b, 0)
	return append(b, ekm...)
}

// Prove signs the session binding with the device credential. The result
// carries the device certificate and the signature.
func Prove(cert tls.Certificate, ekm []byte, purpose string) ([]byte, error) {
	if len(ekm) != exporterLen || purpose == "" {
		return nil, errors.New("door: invalid session binding")
	}
	if len(cert.Certificate) == 0 || len(cert.Certificate[0]) == 0 || len(cert.Certificate[0]) > MaxProof/2 {
		return nil, errors.New("door: device certificate required")
	}
	signer, ok := cert.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, errors.New("door: device key cannot sign")
	}
	data := signedData(purpose, ekm)
	var sig []byte
	var err error
	switch signer.Public().(type) {
	case *ecdsa.PublicKey:
		d := sha256.Sum256(data)
		sig, err = signer.Sign(rand.Reader, d[:], crypto.SHA256)
	case ed25519.PublicKey:
		sig, err = signer.Sign(rand.Reader, data, crypto.Hash(0))
	case *rsa.PublicKey:
		d := sha256.Sum256(data)
		sig, err = signer.Sign(rand.Reader, d[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256})
	default:
		return nil, errors.New("door: unsupported device key")
	}
	if err != nil {
		return nil, err
	}
	if len(sig) == 0 || len(sig) > 1024 {
		return nil, errors.New("door: unexpected signature size")
	}
	der := cert.Certificate[0]
	out := make([]byte, 0, 5+len(der)+len(sig))
	out = append(out, proofVersion)
	out = binary.BigEndian.AppendUint16(out, uint16(len(der)))
	out = append(out, der...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(sig)))
	out = append(out, sig...)
	if len(out) > MaxProof {
		return nil, errors.New("door: proof too large")
	}
	return out, nil
}

// parseProof splits an encoded proof. Trailing bytes (padding) are ignored.
func parseProof(p []byte) (certDER, sig []byte, err error) {
	if len(p) < 5 || p[0] != proofVersion {
		return nil, nil, ErrNotProof
	}
	n := int(binary.BigEndian.Uint16(p[1:3]))
	if n == 0 || 3+n+2 > len(p) {
		return nil, nil, ErrNotProof
	}
	certDER = p[3 : 3+n]
	m := int(binary.BigEndian.Uint16(p[3+n : 5+n]))
	if m == 0 || m > 1024 || 5+n+m > len(p) {
		return nil, nil, ErrNotProof
	}
	return certDER, p[5+n : 5+n+m], nil
}

// Verifier admits the device certificates issued by one CA and pinned by
// the server configuration. It is safe for concurrent use.
type Verifier struct {
	roots *x509.CertPool
	pins  [][sha256.Size]byte
}

// NewVerifier needs the device CA and one to MaxPins leaf pins (SHA-256 of
// the whole DER certificate).
func NewVerifier(roots *x509.CertPool, pins [][sha256.Size]byte) (*Verifier, error) {
	if roots == nil || len(pins) == 0 || len(pins) > MaxPins {
		return nil, errors.New("door: device CA and one to 64 pins required")
	}
	for i, p := range pins {
		for _, q := range pins[:i] {
			if p == q {
				return nil, errors.New("door: duplicate device pin")
			}
		}
	}
	return &Verifier{roots: roots.Clone(), pins: append([][sha256.Size]byte(nil), pins...)}, nil
}

// Check verifies a proof against this session's binding. It returns the
// device certificate and its pin.
func (v *Verifier) Check(proof, ekm []byte, purpose string, now time.Time) (*x509.Certificate, [sha256.Size]byte, error) {
	var none [sha256.Size]byte
	if v == nil || len(ekm) != exporterLen || len(proof) > MaxProof {
		return nil, none, ErrNotProof
	}
	der, sig, err := parseProof(proof)
	if err != nil {
		return nil, none, err
	}
	pin := sha256.Sum256(der)
	match := 0
	for _, p := range v.pins {
		match |= subtle.ConstantTimeCompare(pin[:], p[:])
	}
	if match != 1 {
		return nil, none, ErrUnauthorised
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, none, ErrNotProof
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: v.roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return nil, none, ErrUnauthorised
	}
	var algo x509.SignatureAlgorithm
	switch leaf.PublicKey.(type) {
	case *ecdsa.PublicKey:
		algo = x509.ECDSAWithSHA256
	case ed25519.PublicKey:
		algo = x509.PureEd25519
	case *rsa.PublicKey:
		algo = x509.SHA256WithRSAPSS
	default:
		return nil, none, ErrUnauthorised
	}
	if leaf.CheckSignature(algo, signedData(purpose, ekm), sig) != nil {
		return nil, none, ErrUnauthorised
	}
	return leaf, pin, nil
}

// Knock framing on a stream (the TLS carrier): a two-byte length, the proof
// and random padding inside that length. Any HTTP request starts with an
// ASCII method, which reads as a length far above maxKnock, so ordinary web
// traffic is told apart after two bytes.
const (
	minKnock = 64
	maxKnock = 2048
)

// WriteKnock sends a proof with random padding, so the first record a device
// sends has no fixed size.
func WriteKnock(w io.Writer, proof []byte) error {
	if len(proof) < minKnock-2 || len(proof) > maxKnock-512 {
		return errors.New("door: proof does not fit a knock")
	}
	var r [2]byte
	if _, err := rand.Read(r[:]); err != nil {
		return err
	}
	pad := int(binary.BigEndian.Uint16(r[:]) % 384)
	body := make([]byte, 2+len(proof)+pad)
	binary.BigEndian.PutUint16(body, uint16(len(proof)+pad))
	copy(body[2:], proof)
	if _, err := rand.Read(body[2+len(proof):]); err != nil {
		return err
	}
	_, err := w.Write(body)
	return err
}

// ReadKnock reads what may be a knock. It always returns every byte it
// consumed, so a caller can hand them on to the website when the visitor
// turns out not to be a device. proof is nil when the bytes cannot be one.
func ReadKnock(r io.Reader) (consumed, proof []byte, err error) {
	var h [2]byte
	n, err := io.ReadFull(r, h[:])
	consumed = append(consumed, h[:n]...)
	if err != nil {
		return consumed, nil, err
	}
	l := int(binary.BigEndian.Uint16(h[:]))
	if l < minKnock || l > maxKnock {
		return consumed, nil, nil
	}
	body := make([]byte, l)
	n, err = io.ReadFull(r, body)
	consumed = append(consumed, body[:n]...)
	if err != nil {
		return consumed, nil, err
	}
	return consumed, body, nil
}

// Ack is what the server sends a device once its proof checks out on a
// datagram transport. It is bound to the session, so it cannot be forged or
// replayed either.
func Ack(ekm []byte) []byte {
	h := sha256.New()
	h.Write([]byte("chimera door ack\x00"))
	h.Write(ekm)
	return h.Sum(nil)[:16]
}
