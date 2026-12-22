// SPDX-License-Identifier: Apache-2.0

package releasecheck

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"chimera.dev/releaseverify"
)

func writeFixture(t *testing.T, path string, raw []byte) {
	t.Helper()
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
}
func encodeFixture(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func fixture(t *testing.T) (Inputs, policyRecord, time.Time) {
	t.Helper()
	dir := t.TempDir()
	in := Inputs{Manifest: filepath.Join(dir, "manifest.json"), Signatures: filepath.Join(dir, "signatures.json"), Policy: filepath.Join(dir, "policy.json"), Artifact: filepath.Join(dir, "artifact.bin"), Name: "fixture.bin", OS: "windows", Arch: "amd64"}
	now := time.Unix(1700000100, 0)
	data := []byte("synthetic inert release artifact")
	digest := sha256.Sum256(data)
	m := releaseverify.Manifest{Schema: releaseverify.Schema, Product: "chimera", Channel: "fixture", Version: "1.0.0", Sequence: 8, Issued: now.Unix() - 10, Expires: now.Unix() + 50, Artifacts: []releaseverify.Artifact{{Name: in.Name, OS: in.OS, Arch: in.Arch, Size: int64(len(data)), SHA256: hex.EncodeToString(digest[:])}}}
	manifest, err := releaseverify.EncodeManifest(m)
	if err != nil {
		t.Fatal(err)
	}
	message, err := releaseverify.SigningMessage(manifest)
	if err != nil {
		t.Fatal(err)
	}
	p := policyRecord{Product: m.Product, Channel: m.Channel, Threshold: 2, Floor: 7, MaxValiditySeconds: 60}
	var signatures []signatureRecord
	// Predictable test-only keys. Never provision these as trusted release keys.
	for i, id := range []string{"fixture-one", "fixture-two"} {
		key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(i + 1)}, ed25519.SeedSize))
		p.Keys = append(p.Keys, keyRecord{ID: id, Public: hex.EncodeToString(key.Public().(ed25519.PublicKey))})
		signatures = append(signatures, signatureRecord{ID: id, Value: hex.EncodeToString(ed25519.Sign(key, message))})
	}
	writeFixture(t, in.Manifest, manifest)
	writeFixture(t, in.Signatures, encodeFixture(t, signatures))
	writeFixture(t, in.Policy, encodeFixture(t, p))
	writeFixture(t, in.Artifact, data)
	return in, p, now
}

func TestCheckExistingVerifierComposition(t *testing.T) {
	in, _, now := fixture(t)
	r, err := Check(in, func() time.Time { return now })
	if err != nil || r.InstallAuthorized || r.Sequence != 8 || r.Version != "1.0.0" || r.Scope != "offline_manifest_and_artifact_check" || r.Artifact.Name != in.Name || len(r.ManifestSHA256) != 64 {
		t.Fatal("unexpected check result", r, err)
	}
}

func TestCheckRefusesInvalidCandidate(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*testing.T, *Inputs, policyRecord)
		want   error
	}{
		{"wrong bytes", func(t *testing.T, in *Inputs, _ policyRecord) {
			b, _ := os.ReadFile(in.Artifact)
			b[0] ^= 1
			writeFixture(t, in.Artifact, b)
		}, releaseverify.ErrArtifact},
		{"wrong target", func(_ *testing.T, in *Inputs, _ policyRecord) { in.OS = "linux" }, releaseverify.ErrArtifact},
		{"floor", func(t *testing.T, in *Inputs, p policyRecord) {
			p.Floor = 8
			writeFixture(t, in.Policy, encodeFixture(t, p))
		}, releaseverify.ErrRollback},
		{"scope", func(t *testing.T, in *Inputs, p policyRecord) {
			p.Channel = "other"
			writeFixture(t, in.Policy, encodeFixture(t, p))
		}, releaseverify.ErrScope},
		{"unknown field", func(t *testing.T, in *Inputs, p policyRecord) {
			b := encodeFixture(t, p)
			writeFixture(t, in.Policy, append(b[:len(b)-1], []byte(`,"extra":1}`)...))
		}, ErrInput},
		{"duplicate field", func(t *testing.T, in *Inputs, p policyRecord) {
			b := encodeFixture(t, p)
			writeFixture(t, in.Policy, append(b[:len(b)-1], []byte(`,"floor":7}`)...))
		}, ErrInput},
		{"duplicate key id", func(t *testing.T, in *Inputs, p policyRecord) {
			p.Keys[1].ID = p.Keys[0].ID
			writeFixture(t, in.Policy, encodeFixture(t, p))
		}, ErrInput},
		{"duplicate signatures", func(t *testing.T, in *Inputs, _ policyRecord) {
			b, _ := os.ReadFile(in.Signatures)
			var s []signatureRecord
			_ = json.Unmarshal(b, &s)
			s[1] = s[0]
			writeFixture(t, in.Signatures, encodeFixture(t, s))
		}, ErrInput},
		{"wrong signature", func(t *testing.T, in *Inputs, _ policyRecord) {
			b, _ := os.ReadFile(in.Signatures)
			var s []signatureRecord
			_ = json.Unmarshal(b, &s)
			s[0].Value = hex.EncodeToString(make([]byte, ed25519.SignatureSize))
			writeFixture(t, in.Signatures, encodeFixture(t, s))
		}, releaseverify.ErrSignature},
		{"truncated manifest", func(t *testing.T, in *Inputs, _ policyRecord) { writeFixture(t, in.Manifest, []byte(`{`)) }, releaseverify.ErrManifest},
		{"oversized input", func(t *testing.T, in *Inputs, _ policyRecord) {
			writeFixture(t, in.Signatures, bytes.Repeat([]byte{'x'}, inputLimit+1))
		}, ErrInput},
		{"directory artifact", func(_ *testing.T, in *Inputs, _ policyRecord) { in.Artifact = filepath.Dir(in.Artifact) }, ErrInput},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in, p, now := fixture(t)
			tc.change(t, &in, p)
			r, err := Check(in, func() time.Time { return now })
			if !errors.Is(err, tc.want) || r != (Result{}) {
				t.Fatal("wrong failure", r, err)
			}
		})
	}
}

func TestCheckRechecksExpiryAtCompletion(t *testing.T) {
	in, _, now := fixture(t)
	calls := 0
	r, err := Check(in, func() time.Time {
		calls++
		if calls > 1 {
			return now.Add(time.Minute)
		}
		return now
	})
	if !errors.Is(err, releaseverify.ErrTime) || r != (Result{}) {
		t.Fatal("expired candidate reported current", r, err)
	}
}
