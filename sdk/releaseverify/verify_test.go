// SPDX-License-Identifier: Apache-2.0

package releaseverify

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

var payload = []byte("test release artifact, not executable")

func fixture(t testing.TB) (Manifest, Policy, []ed25519.PrivateKey) {
	t.Helper()
	d := sha256.Sum256(payload)
	m := Manifest{Schema: Schema, Product: "chimera", Channel: "stable", Version: "1.0.0", Sequence: 8, Issued: 1700000000, Expires: 1700003600, Artifacts: []Artifact{{Name: "chimera.exe", OS: "windows", Arch: "amd64", Size: int64(len(payload)), SHA256: hex.EncodeToString(d[:])}}}
	p := Policy{Product: "chimera", Channel: "stable", Keys: map[string]ed25519.PublicKey{}, Threshold: 2, Floor: 7, Now: time.Unix(1700000100, 0), MaxValidity: time.Hour}
	var keys []ed25519.PrivateKey
	for i, id := range []string{"one", "two"} {
		// Deterministic TEST-ONLY keys. Never use these keys for releases.
		k := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(i + 1)}, ed25519.SeedSize))
		keys = append(keys, k)
		p.Keys[id] = k.Public().(ed25519.PublicKey)
	}
	return m, p, keys
}

func requireError(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("got %v want %v", err, want)
	}
}

func TestManifestValidation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Manifest)
	}{
		{"unknown schema", func(m *Manifest) { m.Schema = 2 }}, {"zero sequence", func(m *Manifest) { m.Sequence = 0 }}, {"bad times", func(m *Manifest) { m.Expires = m.Issued }}, {"no artifacts", func(m *Manifest) { m.Artifacts = nil }},
		{"traversal", func(m *Manifest) { m.Artifacts[0].Name = "../bad" }}, {"path", func(m *Manifest) { m.Artifacts[0].Name = "dir/file" }}, {"backslash", func(m *Manifest) { m.Artifacts[0].Name = `dir\file` }}, {"colon", func(m *Manifest) { m.Artifacts[0].Name = "C:foo" }}, {"trailing dot", func(m *Manifest) { m.Artifacts[0].Name = "foo." }}, {"uppercase os", func(m *Manifest) { m.Artifacts[0].OS = "Windows" }},
		{"bad hash", func(m *Manifest) { m.Artifacts[0].SHA256 = strings.Repeat("z", 64) }}, {"uppercase hash", func(m *Manifest) { m.Artifacts[0].SHA256 = strings.ToUpper(m.Artifacts[0].SHA256) }}, {"zero size", func(m *Manifest) { m.Artifacts[0].Size = 0 }}, {"oversize", func(m *Manifest) { m.Artifacts[0].Size = MaxArtifactBytes + 1 }}, {"duplicate target", func(m *Manifest) { m.Artifacts = append(m.Artifacts, m.Artifacts[0]) }}, {"case alias", func(m *Manifest) {
			a := m.Artifacts[0]
			a.Name = strings.ToUpper(a.Name)
			m.Artifacts = append(m.Artifacts, a)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, _, _ := fixture(t)
			tc.change(&m)
			_, err := EncodeManifest(m)
			requireError(t, err, ErrManifest)
		})
	}
}

func FuzzDecode(f *testing.F) {
	m, _, _ := fixture(f)
	b, err := EncodeManifest(m)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b)
	f.Add([]byte(`{"schema":1,"schema":1}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := decode(b)
		if err == nil {
			canonical, err := EncodeManifest(m)
			if err != nil || !bytes.Equal(b, canonical) {
				t.Fatal("noncanonical accepted")
			}
		}
	})
}
