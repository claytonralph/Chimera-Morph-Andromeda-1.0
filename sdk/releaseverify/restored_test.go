// SPDX-License-Identifier: Apache-2.0

package releaseverify

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"testing"
	"time"
)

func signed(t testing.TB, m Manifest, keys []ed25519.PrivateKey) ([]byte, []Signature) {
	t.Helper()
	b, err := EncodeManifest(m)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := SigningMessage(b)
	if err != nil {
		t.Fatal(err)
	}
	return b, []Signature{{"one", ed25519.Sign(keys[0], msg)}, {"two", ed25519.Sign(keys[1], msg)}}
}

func TestValidRelease(t *testing.T) {
	m, p, k := fixture(t)
	b, s := signed(t, m, k)
	v, err := Verify(b, s, p)
	if err != nil {
		t.Fatal(err)
	}
	if v.Sequence() != m.Sequence || v.Version() != m.Version || v.ManifestDigest() != sha256.Sum256(b) {
		t.Fatal("wrong verified identity")
	}
	a, err := v.Artifact("chimera.exe", "windows", "amd64")
	if err != nil || a != m.Artifacts[0] {
		t.Fatal(a, err)
	}
	a.Size = 1
	m.Artifacts[0].Size = 2 // returned values cannot mutate verified state
	if err := v.VerifyArtifact("chimera.exe", "windows", "amd64", bytes.NewReader(payload)); err != nil {
		t.Fatal(err)
	}
}

func TestSignatureFailures(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*[]byte, *[]Signature, *Policy)
		want   error
	}{
		{"tampered canonical bytes", func(b *[]byte, s *[]Signature, p *Policy) {
			*b = bytes.Replace(*b, []byte("1.0.0"), []byte("1.0.1"), 1)
		}, ErrSignature},
		{"bad signature", func(b *[]byte, s *[]Signature, p *Policy) { (*s)[0].Value[0] ^= 1 }, ErrSignature},
		{"truncated signature", func(b *[]byte, s *[]Signature, p *Policy) { (*s)[0].Value = (*s)[0].Value[:10] }, ErrSignature},
		{"threshold", func(b *[]byte, s *[]Signature, p *Policy) { *s = (*s)[:1] }, ErrSignature},
		{"duplicate signer", func(b *[]byte, s *[]Signature, p *Policy) { (*s)[1] = (*s)[0] }, ErrSignature},
		{"unknown signer", func(b *[]byte, s *[]Signature, p *Policy) { (*s)[1].KeyID = "unknown" }, ErrSignature},
		{"duplicate key alias", func(b *[]byte, s *[]Signature, p *Policy) { p.Keys["two"] = p.Keys["one"] }, ErrPolicy},
		{"zero threshold", func(b *[]byte, s *[]Signature, p *Policy) { p.Threshold = 0 }, ErrPolicy},
		{"short public key", func(b *[]byte, s *[]Signature, p *Policy) { p.Keys["one"] = []byte{1} }, ErrPolicy},
		{"extra invalid signature", func(b *[]byte, s *[]Signature, p *Policy) { p.Threshold = 1; (*s)[1].Value[0] ^= 1 }, ErrSignature},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, p, k := fixture(t)
			b, s := signed(t, m, k)
			tc.change(&b, &s, &p)
			v, err := Verify(b, s, p)
			requireError(t, err, tc.want)
			if v.valid {
				t.Fatal("failure returned valid result")
			}
		})
	}
}

func TestScopeTimeAndRollback(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Manifest, *Policy)
		want   error
	}{
		{"other product", func(m *Manifest, p *Policy) { m.Product = "other" }, ErrScope},
		{"other channel", func(m *Manifest, p *Policy) { m.Channel = "preview" }, ErrScope},
		{"same sequence", func(m *Manifest, p *Policy) { p.Floor = m.Sequence }, ErrRollback},
		{"lower sequence", func(m *Manifest, p *Policy) { p.Floor = m.Sequence + 1 }, ErrRollback},
		{"future", func(m *Manifest, p *Policy) { p.Now = time.Unix(m.Issued-1, 0) }, ErrTime},
		{"expiry exclusive", func(m *Manifest, p *Policy) { p.Now = time.Unix(m.Expires, 0) }, ErrTime},
		{"too long", func(m *Manifest, p *Policy) { p.MaxValidity = time.Minute }, ErrTime},
		{"zero clock", func(m *Manifest, p *Policy) { p.Now = time.Time{} }, ErrPolicy},
		{"max floor", func(m *Manifest, p *Policy) { p.Floor = ^uint64(0) }, ErrRollback},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, p, k := fixture(t)
			tc.change(&m, &p)
			b, s := signed(t, m, k)
			_, err := Verify(b, s, p)
			requireError(t, err, tc.want)
		})
	}
	m, p, k := fixture(t)
	p.Now = time.Unix(m.Issued, 0)
	b, s := signed(t, m, k)
	if _, err := Verify(b, s, p); err != nil {
		t.Fatal(err)
	}
}

func TestRejectNoncanonicalEvenSigned(t *testing.T) {
	m, p, k := fixture(t)
	b, _ := signed(t, m, k)
	for _, raw := range [][]byte{append([]byte(" "), b...), append(append([]byte{}, b...), '\n'), bytes.Replace(b, []byte(`"schema":1`), []byte(`"schema":1,"schema":1`), 1), bytes.Replace(b, []byte(`"schema":1`), []byte(`"Schema":1`), 1), bytes.Replace(b, []byte(`"schema":1`), []byte(`"schema":1,"extra":0`), 1), bytes.Replace(b, []byte(`"schema":1,`), nil, 1), bytes.Replace(b, []byte(`"schema":1,"product":"chimera"`), []byte(`"product":"chimera","schema":1`), 1), bytes.Repeat([]byte{' '}, MaxManifestBytes+1), nil} {
		msg := append([]byte(domain), raw...)
		s := []Signature{{"one", ed25519.Sign(k[0], msg)}, {"two", ed25519.Sign(k[1], msg)}}
		_, err := Verify(raw, s, p)
		requireError(t, err, ErrManifest)
	}
}

func TestRepeatedVerification(t *testing.T) {
	m, p, k := fixture(t)
	b, s := signed(t, m, k)
	for i := 0; i < 1000; i++ {
		v, err := Verify(b, s, p)
		if err != nil {
			t.Fatal(err)
		}
		if err := v.VerifyArtifact("chimera.exe", "windows", "amd64", bytes.NewReader(payload)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDomainSeparation(t *testing.T) {
	m, p, k := fixture(t)
	b, _ := signed(t, m, k)
	s := []Signature{{"one", ed25519.Sign(k[0], b)}, {"two", ed25519.Sign(k[1], b)}}
	_, err := Verify(b, s, p)
	requireError(t, err, ErrSignature)
}
