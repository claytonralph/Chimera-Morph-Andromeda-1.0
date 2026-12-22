// SPDX-License-Identifier: Apache-2.0

// Original Chimera engineering contribution.
package releaseverify

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"time"
)

const (
	Schema                 = 1
	MaxManifestBytes       = 256 << 10
	MaxArtifacts           = 256
	MaxSignatures          = 32
	MaxArtifactBytes int64 = 16 << 30
	domain                 = "Chimera release manifest v1\x00"
)

var (
	ErrManifest  = errors.New("invalid release manifest")
	ErrPolicy    = errors.New("invalid trusted release policy")
	ErrSignature = errors.New("release signature verification failed")
	ErrScope     = errors.New("release scope mismatch")
	ErrTime      = errors.New("release outside trusted validity window")
	ErrRollback  = errors.New("release sequence not above trusted floor")
	ErrArtifact  = errors.New("artifact verification failed")
	ErrCandidate = errors.New("release candidate identity changed")
)

// Artifact describes one exact file. Names are basenames, never paths.
type Artifact struct {
	Name   string `json:"name"`
	OS     string `json:"os"`
	Arch   string `json:"arch"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Manifest is encoded with EncodeManifest. Sequence, not Version, orders releases.
// Timestamps are UTC Unix seconds; Expires is exclusive.
type Manifest struct {
	Schema    int        `json:"schema"`
	Product   string     `json:"product"`
	Channel   string     `json:"channel"`
	Version   string     `json:"version"`
	Sequence  uint64     `json:"sequence"`
	Issued    int64      `json:"issued"`
	Expires   int64      `json:"expires"`
	Artifacts []Artifact `json:"artifacts"`
}

type Signature struct {
	KeyID string
	Value []byte
}

// Policy must be supplied by the trusted application, not the update server.
// Keys and the release floor are scoped to this product/channel. The caller must
// protect them, supply a trusted clock, and serialize update transactions.
type Policy struct {
	Product, Channel string
	Keys             map[string]ed25519.PublicKey
	Threshold        int
	Floor            uint64
	Now              time.Time
	MaxValidity      time.Duration
}

// Verified is an opaque result of verification; its zero value cannot verify files.
// It is not install authorization and does not persist anti-rollback state.
type Verified struct {
	manifest Manifest
	digest   [sha256.Size]byte
	valid    bool
}

func token(s string, max int) bool {
	if len(s) == 0 || len(s) > max {
		return false
	}
	for i, c := range []byte(s) {
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !alnum && (i == 0 || c != '-' && c != '_' && c != '.') {
			return false
		}
	}
	return true
}

func validate(m Manifest) error {
	if m.Schema != Schema || !token(m.Product, 64) || !token(m.Channel, 64) || !token(m.Version, 128) || m.Sequence == 0 || m.Issued <= 0 || m.Expires <= m.Issued || len(m.Artifacts) == 0 || len(m.Artifacts) > MaxArtifacts {
		return ErrManifest
	}
	seen := make(map[string]bool, len(m.Artifacts))
	for _, a := range m.Artifacts {
		if !token(a.Name, 128) || strings.HasSuffix(a.Name, ".") || !token(a.OS, 32) || a.OS != strings.ToLower(a.OS) || !token(a.Arch, 32) || a.Arch != strings.ToLower(a.Arch) || a.Size <= 0 || a.Size > MaxArtifactBytes || len(a.SHA256) != 64 {
			return ErrManifest
		}
		d, err := hex.DecodeString(a.SHA256)
		if err != nil || hex.EncodeToString(d) != a.SHA256 {
			return ErrManifest
		}
		if a.OS == "windows" && reservedWindowsName(a.Name) {
			return ErrManifest
		}
		// Case-fold basenames to avoid ambiguous selection on Windows.
		key := a.OS + "/" + a.Arch + "/" + strings.ToLower(a.Name)
		if seen[key] {
			return ErrManifest
		}
		seen[key] = true
	}
	return nil
}

// A Windows device basename remains reserved even when it has an extension.
func reservedWindowsName(name string) bool {
	base, _, _ := strings.Cut(strings.ToUpper(name), ".")
	switch base {
	case "CON", "PRN", "AUX", "NUL":
		return true
	}
	return len(base) == 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) && base[3] >= '1' && base[3] <= '9'
}

// EncodeManifest defines the v1 canonical byte representation. The same bytes
// must be retained for verification; JSON whitespace or field order is not flexible.
func EncodeManifest(m Manifest) ([]byte, error) {
	if err := validate(m); err != nil {
		return nil, err
	}
	b, err := json.Marshal(m)
	if err != nil || len(b) > MaxManifestBytes {
		return nil, ErrManifest
	}
	return b, nil
}

func decode(b []byte) (Manifest, error) {
	var m Manifest
	if len(b) == 0 || len(b) > MaxManifestBytes {
		return m, ErrManifest
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return m, ErrManifest
	}
	canonical, err := EncodeManifest(m)
	// Exact equality rejects duplicate, unknown, missing, reordered or alternate
	// fields/encodings, trailing bytes, and case-insensitive JSON aliases.
	if err != nil || !bytes.Equal(b, canonical) {
		return Manifest{}, ErrManifest
	}
	return m, nil
}

func checkPolicy(p Policy) error {
	if !token(p.Product, 64) || !token(p.Channel, 64) || p.Now.IsZero() || p.Now.Unix() <= 0 || p.MaxValidity < time.Second || p.Threshold < 1 || p.Threshold > len(p.Keys) || len(p.Keys) > MaxSignatures {
		return ErrPolicy
	}
	seen := make(map[string]bool, len(p.Keys))
	for id, key := range p.Keys {
		if !token(id, 64) || len(key) != ed25519.PublicKeySize || seen[string(key)] {
			return ErrPolicy
		}
		seen[string(key)] = true
	}
	return nil
}

// Verify verifies an exact canonical manifest and distinct trusted signatures.
// Unknown, duplicate or invalid signatures fail closed, even above threshold.
// Neither the input nor the returned value grants installation permission.
func Verify(b []byte, sigs []Signature, p Policy) (Verified, error) {
	if err := checkPolicy(p); err != nil {
		return Verified{}, err
	}
	m, err := decode(b)
	if err != nil {
		return Verified{}, err
	}
	if len(sigs) < p.Threshold || len(sigs) > MaxSignatures {
		return Verified{}, ErrSignature
	}
	msg := append([]byte(domain), b...)
	seen := make(map[string]bool, len(sigs))
	for _, s := range sigs {
		key, ok := p.Keys[s.KeyID]
		if !ok || seen[s.KeyID] || len(s.Value) != ed25519.SignatureSize || !ed25519.Verify(key, msg, s.Value) {
			return Verified{}, ErrSignature
		}
		seen[s.KeyID] = true
	}
	if m.Product != p.Product || m.Channel != p.Channel {
		return Verified{}, ErrScope
	}
	now := p.Now.Unix()
	if now < m.Issued || now >= m.Expires || m.Expires-m.Issued > int64(p.MaxValidity/time.Second) {
		return Verified{}, ErrTime
	}
	if m.Sequence <= p.Floor {
		return Verified{}, ErrRollback
	}
	return Verified{manifest: m, digest: sha256.Sum256(b), valid: true}, nil
}

func (v Verified) Sequence() uint64                  { return v.manifest.Sequence }
func (v Verified) Version() string                   { return v.manifest.Version }
func (v Verified) ManifestDigest() [sha256.Size]byte { return v.digest }

// Artifact returns metadata for an exact name and platform match, by value.
func (v Verified) Artifact(name, os, arch string) (Artifact, error) {
	if v.valid {
		for _, a := range v.manifest.Artifacts {
			if a.Name == name && a.OS == os && a.Arch == arch {
				return a, nil
			}
		}
	}
	return Artifact{}, ErrArtifact
}

// Reject an absent reader even when its interface contains a concrete type.
func missingReader(r io.Reader) bool {
	if r == nil {
		return true
	}
	v := reflect.ValueOf(r)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	}
	return false
}

// A reader that repeatedly returns no data or violates the Reader contract
// cannot establish artifact integrity. This does not impose an I/O deadline.
type artifactReader struct {
	reader io.Reader
	empty  int
}

func (r *artifactReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	if n < 0 || n > len(p) {
		return 0, ErrArtifact
	}
	if n == 0 && err == nil {
		r.empty++
		if r.empty >= 100 {
			return 0, io.ErrNoProgress
		}
	} else {
		r.empty = 0
	}
	return n, err
}

// VerifyArtifact hashes at most declared size + 1 bytes, requiring exact size
// and digest. The caller must install ONLY the verified immutable staged bytes,
// recheck the release policy at commit, and handle IO deadlines externally.
func (v Verified) VerifyArtifact(name, os, arch string, r io.Reader) error {
	a, err := v.Artifact(name, os, arch)
	if err != nil || missingReader(r) {
		return ErrArtifact
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(&artifactReader{reader: r}, a.Size+1))
	if err != nil {
		return fmt.Errorf("%w: read failed", ErrArtifact)
	}
	if n != a.Size {
		return ErrArtifact
	}
	expected, _ := hex.DecodeString(a.SHA256)
	if subtle.ConstantTimeCompare(h.Sum(nil), expected) != 1 {
		return ErrArtifact
	}
	return nil
}

// SigningMessage produces domain-separated bytes for an offline Ed25519 signer.
// This package contains no release private keys and does not perform key custody.
func SigningMessage(b []byte) ([]byte, error) {
	if _, err := decode(b); err != nil {
		return nil, err
	}
	return append([]byte(domain), b...), nil
}
