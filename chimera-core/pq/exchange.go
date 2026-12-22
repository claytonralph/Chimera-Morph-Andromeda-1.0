// SPDX-License-Identifier: Apache-2.0

// Package pq renews a tunnel's preshared key with a hybrid post-quantum key
// exchange: ML-KEM-768 (FIPS 203) combined with X25519.
//
// The exchange runs inside an established tunnel, so every message is
// already authenticated and replay-protected by the tunnel. Each message is
// also bound to the current preshared key, so both sides agree on the key
// being replaced before they switch. The new key is
//
//	HKDF-SHA256(secret = ML-KEM shared secret || X25519 shared secret,
//	            salt   = current preshared key,
//	            info   = label || transcript hash)
//
// An attacker must break both ML-KEM-768 and X25519, and know the current
// key, to learn the next one. The tunnel handshake mixes the preshared key
// into every session, so sessions after a renewal are protected even
// against an adversary who records traffic now and has a quantum computer
// later.
//
// Messages (one datagram each, big-endian, "CPQ1" magic):
//
//	hello   client→server  nonce[16] x25519[32] mlkem-ek[1184] tag[32]
//	reply   server→client  nonce[16] x25519[32] mlkem-ct[1088] confirm[32] tag[32]
//	confirm client→server  nonce[16] confirm[32]
//	ack     server→client  nonce[16] ack[32]
//
// The server installs the new key when it receives a valid confirm and
// answers with an ack; the client installs it when the ack arrives.
package pq

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/sha256"
	"errors"
	"io"
)

// KeySize is the size of a preshared key and of a static public key.
const KeySize = 32

// Key is a 256-bit key: a preshared key or a static public key.
type Key [KeySize]byte

const (
	typeHello   byte = 1
	typeReply   byte = 2
	typeConfirm byte = 3
	typeAck     byte = 4
)

const (
	nonceSize = 16
	macSize   = 32
	header    = 5 // magic + type

	helloSize   = header + nonceSize + 32 + mlkem.EncapsulationKeySize768 + macSize
	replySize   = header + nonceSize + 32 + mlkem.CiphertextSize768 + macSize + macSize
	confirmSize = header + nonceSize + macSize
	ackSize     = header + nonceSize + macSize
)

// MaxMessageSize bounds every message (1269 bytes, set by the ML-KEM-768
// encapsulation key). It fits one packet in Chimera's 1420-byte tunnel; a
// tunnel below 1297 bytes fragments it.
const MaxMessageSize = helloSize

var magic = [4]byte{'C', 'P', 'Q', '1'}

// Errors. None of them carries key material.
var (
	ErrMalformed = errors.New("post-quantum exchange: malformed message")
	ErrAuth      = errors.New("post-quantum exchange: authentication failed")
	ErrNonce     = errors.New("post-quantum exchange: message for another exchange")
)

const (
	labelTranscript = "Chimera PQ v1 transcript"
	labelAuth       = "Chimera PQ v1 auth"
	labelPSK        = "Chimera PQ v1 psk"
	labelServerConf = "Chimera PQ v1 server confirm"
	labelClientConf = "Chimera PQ v1 client confirm"
	labelAck        = "Chimera PQ v1 server applied"
)

func mac(key []byte, parts ...[]byte) []byte {
	h := hmac.New(sha256.New, key)
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

// authKey binds messages to the current preshared key without using that
// key directly as a MAC key.
func authKey(current Key) []byte { return mac(current[:], []byte(labelAuth)) }

func transcript(clientStatic, serverStatic Key, nonce, xc, ek, xs, ct []byte) []byte {
	h := sha256.New()
	h.Write([]byte(labelTranscript))
	h.Write(clientStatic[:])
	h.Write(serverStatic[:])
	h.Write(nonce)
	h.Write(xc)
	h.Write(ek)
	h.Write(xs)
	h.Write(ct)
	return h.Sum(nil)
}

func derive(current Key, ssK, ssX, th []byte) (Key, error) {
	secret := append(append([]byte{}, ssK...), ssX...)
	info := append([]byte(labelPSK), th...)
	raw, err := hkdf.Key(sha256.New, secret, current[:], string(info), KeySize)
	clear(secret)
	if err != nil {
		return Key{}, err
	}
	var k Key
	copy(k[:], raw)
	clear(raw)
	return k, nil
}

func frame(t byte, size int) []byte {
	b := make([]byte, header, size)
	copy(b, magic[:])
	b[4] = t
	return b
}

// Peek returns a message's type and exchange nonce without verifying it.
func Peek(msg []byte) (byte, [nonceSize]byte, error) {
	var n [nonceSize]byte
	if len(msg) < header+nonceSize || !bytes.Equal(msg[:4], magic[:]) {
		return 0, n, ErrMalformed
	}
	want := map[byte]int{typeHello: helloSize, typeReply: replySize, typeConfirm: confirmSize, typeAck: ackSize}[msg[4]]
	if want == 0 || len(msg) != want {
		return 0, n, ErrMalformed
	}
	copy(n[:], msg[header:])
	return msg[4], n, nil
}

// ClientExchange is one renewal started by the client.
type ClientExchange struct {
	current      Key
	clientStatic Key
	serverStatic Key
	nonce        [nonceSize]byte
	x            *ecdh.PrivateKey
	dk           *mlkem.DecapsulationKey768
	hello        []byte
	confirm      []byte
	next         Key
	th           []byte
	confirmed    bool
}

// StartExchange creates the hello message. clientStatic and serverStatic
// are the tunnel's static public keys; current is the preshared key in use.
func StartExchange(rand io.Reader, current, clientStatic, serverStatic Key) (*ClientExchange, []byte, error) {
	c := &ClientExchange{current: current, clientStatic: clientStatic, serverStatic: serverStatic}
	if _, err := io.ReadFull(rand, c.nonce[:]); err != nil {
		return nil, nil, err
	}
	var err error
	if c.x, err = ecdh.X25519().GenerateKey(rand); err != nil {
		return nil, nil, err
	}
	if c.dk, err = mlkem.GenerateKey768(); err != nil {
		return nil, nil, err
	}
	b := frame(typeHello, helloSize)
	b = append(b, c.nonce[:]...)
	b = append(b, c.x.PublicKey().Bytes()...)
	b = append(b, c.dk.EncapsulationKey().Bytes()...)
	b = append(b, mac(authKey(current), b)...)
	c.hello = b
	return c, b, nil
}

// Hello returns the hello message, for retransmission.
func (c *ClientExchange) Hello() []byte { return c.hello }

// HandleReply verifies the server's reply and returns the confirm message.
// A repeated reply for a confirmed exchange returns the same confirm.
func (c *ClientExchange) HandleReply(msg []byte) ([]byte, error) {
	t, n, err := Peek(msg)
	if err != nil || t != typeReply {
		return nil, ErrMalformed
	}
	if n != c.nonce {
		return nil, ErrNonce
	}
	body := msg[:len(msg)-macSize]
	if !hmac.Equal(msg[len(msg)-macSize:], mac(authKey(c.current), body)) {
		return nil, ErrAuth
	}
	if c.confirmed {
		return c.confirm, nil
	}
	p := msg[header+nonceSize:]
	xs, ct, serverConfirm := p[:32], p[32:32+mlkem.CiphertextSize768], p[32+mlkem.CiphertextSize768:32+mlkem.CiphertextSize768+macSize]
	peer, err := ecdh.X25519().NewPublicKey(xs)
	if err != nil {
		return nil, ErrAuth
	}
	ssX, err := c.x.ECDH(peer)
	if err != nil {
		return nil, ErrAuth
	}
	ssK, err := c.dk.Decapsulate(ct)
	if err != nil {
		return nil, ErrAuth
	}
	th := transcript(c.clientStatic, c.serverStatic, c.nonce[:], c.x.PublicKey().Bytes(), c.dk.EncapsulationKey().Bytes(), xs, ct)
	next, err := derive(c.current, ssK, ssX, th)
	clear(ssK)
	clear(ssX)
	if err != nil {
		return nil, err
	}
	if !hmac.Equal(serverConfirm, mac(next[:], []byte(labelServerConf), th)) {
		clear(next[:])
		return nil, ErrAuth
	}
	c.next, c.th, c.confirmed = next, th, true
	b := frame(typeConfirm, confirmSize)
	b = append(b, c.nonce[:]...)
	b = append(b, mac(next[:], []byte(labelClientConf), th)...)
	c.confirm = b
	return b, nil
}

// Confirmed reports whether a valid reply arrived, so NextKey is known.
func (c *ClientExchange) Confirmed() bool { return c.confirmed }

// Confirm returns the confirm message, for retransmission.
func (c *ClientExchange) Confirm() []byte { return c.confirm }

// HandleAck verifies that the server installed the new key.
func (c *ClientExchange) HandleAck(msg []byte) error {
	t, n, err := Peek(msg)
	if err != nil || t != typeAck {
		return ErrMalformed
	}
	if n != c.nonce {
		return ErrNonce
	}
	if !c.confirmed || !hmac.Equal(msg[header+nonceSize:], mac(c.next[:], []byte(labelAck), c.th)) {
		return ErrAuth
	}
	return nil
}

// NextKey returns the new preshared key once the reply was verified.
func (c *ClientExchange) NextKey() Key { return c.next }

// ServerExchange is the server's side of one renewal.
type ServerExchange struct {
	nonce [nonceSize]byte
	next  Key
	th    []byte
	reply []byte
	ack   []byte
}

// Respond verifies a hello and creates the reply. The new key is not
// installed until a valid confirm arrives.
func Respond(rand io.Reader, current, clientStatic, serverStatic Key, hello []byte) (*ServerExchange, []byte, error) {
	t, n, err := Peek(hello)
	if err != nil || t != typeHello {
		return nil, nil, ErrMalformed
	}
	body := hello[:len(hello)-macSize]
	if !hmac.Equal(hello[len(hello)-macSize:], mac(authKey(current), body)) {
		return nil, nil, ErrAuth
	}
	p := hello[header+nonceSize:]
	xcRaw, ekRaw := p[:32], p[32:32+mlkem.EncapsulationKeySize768]
	xc, err := ecdh.X25519().NewPublicKey(xcRaw)
	if err != nil {
		return nil, nil, ErrAuth
	}
	ek, err := mlkem.NewEncapsulationKey768(ekRaw)
	if err != nil {
		return nil, nil, ErrAuth
	}
	x, err := ecdh.X25519().GenerateKey(rand)
	if err != nil {
		return nil, nil, err
	}
	ssX, err := x.ECDH(xc)
	if err != nil {
		return nil, nil, ErrAuth
	}
	ssK, ct := ek.Encapsulate()
	th := transcript(clientStatic, serverStatic, n[:], xcRaw, ekRaw, x.PublicKey().Bytes(), ct)
	next, err := derive(current, ssK, ssX, th)
	clear(ssK)
	clear(ssX)
	if err != nil {
		return nil, nil, err
	}
	s := &ServerExchange{nonce: n, next: next, th: th}
	b := frame(typeReply, replySize)
	b = append(b, n[:]...)
	b = append(b, x.PublicKey().Bytes()...)
	b = append(b, ct...)
	b = append(b, mac(next[:], []byte(labelServerConf), th)...)
	b = append(b, mac(authKey(current), b)...)
	s.reply = b
	return s, b, nil
}

// Nonce identifies this exchange.
func (s *ServerExchange) Nonce() [nonceSize]byte { return s.nonce }

// Reply returns the reply, for a repeated hello.
func (s *ServerExchange) Reply() []byte { return s.reply }

// HandleConfirm verifies the client's confirm and returns the ack. The
// caller installs NextKey before sending the ack.
func (s *ServerExchange) HandleConfirm(msg []byte) ([]byte, error) {
	t, n, err := Peek(msg)
	if err != nil || t != typeConfirm {
		return nil, ErrMalformed
	}
	if n != s.nonce {
		return nil, ErrNonce
	}
	if !hmac.Equal(msg[header+nonceSize:], mac(s.next[:], []byte(labelClientConf), s.th)) {
		return nil, ErrAuth
	}
	if s.ack == nil {
		b := frame(typeAck, ackSize)
		b = append(b, n[:]...)
		b = append(b, mac(s.next[:], []byte(labelAck), s.th)...)
		s.ack = b
	}
	return s.ack, nil
}

// NextKey returns the key this exchange agreed.
func (s *ServerExchange) NextKey() Key { return s.next }
