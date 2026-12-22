// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"chimera.dev/chimeraapp/internal/releasecheck"
	"chimera.dev/releaseverify"
)

func TestReleaseCheckCommandInvalidInvocation(t *testing.T) {
	for _, args := range [][]string{nil, {"missing"}, {"a", "b", "c", "d", "e", "f", "g", "extra"}, {"missing", "missing", "missing", "missing", "artifact", "linux", "amd64"}} {
		var out bytes.Buffer
		if err := runReleaseCheck(args, &out); err == nil || out.Len() != 0 {
			t.Fatal("invalid invocation returned report", err)
		}
	}
}

type releaseReportWriter func([]byte) (int, error)

func (w releaseReportWriter) Write(p []byte) (int, error) { return w(p) }

func TestReleaseCheckCommandReportDelivery(t *testing.T) {
	dir := t.TempDir()
	data := []byte("inert offline artifact")
	digest := sha256.Sum256(data)
	now := time.Now().Unix()
	m := releaseverify.Manifest{
		Schema: releaseverify.Schema, Product: "chimera", Channel: "fixture",
		Version: "1.0.0", Sequence: 8, Issued: now - 60, Expires: now + 600,
		Artifacts: []releaseverify.Artifact{{Name: "fixture.bin", OS: "linux", Arch: "amd64", Size: int64(len(data)), SHA256: hex.EncodeToString(digest[:])}},
	}
	manifest, err := releaseverify.EncodeManifest(m)
	if err != nil {
		t.Fatal(err)
	}
	message, err := releaseverify.SigningMessage(manifest)
	if err != nil {
		t.Fatal(err)
	}
	// Predictable test-only keys, never a production trust policy.
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{42}, ed25519.SeedSize))
	policy := []byte(`{"product":"chimera","channel":"fixture","keys":[{"key_id":"fixture","public_key":"` + hex.EncodeToString(key.Public().(ed25519.PublicKey)) + `"}],"threshold":1,"floor":7,"max_validity_seconds":1200}`)
	sigs := []byte(`[{"key_id":"fixture","signature":"` + hex.EncodeToString(ed25519.Sign(key, message)) + `"}]`)
	var args []string
	for _, item := range []struct {
		name string
		raw  []byte
	}{{"manifest.json", manifest}, {"signatures.json", sigs}, {"policy.json", policy}, {"artifact.bin", data}} {
		path := filepath.Join(dir, item.name)
		if err := os.WriteFile(path, item.raw, 0600); err != nil {
			t.Fatal(err)
		}
		args = append(args, path)
	}
	args = append(args, "fixture.bin", "linux", "amd64")
	var out bytes.Buffer
	if err := runReleaseCheck(args, &out); err != nil {
		t.Fatal(err)
	}
	var result releasecheck.Result
	if err := json.Unmarshal(out.Bytes(), &result); err != nil || result.InstallAuthorized || result.Sequence != 8 || result.Scope != "offline_manifest_and_artifact_check" || result.Artifact.Name != "fixture.bin" || !bytes.HasSuffix(out.Bytes(), []byte("\n")) {
		t.Fatal("invalid report", err)
	}
	for _, tc := range []struct {
		name  string
		write releaseReportWriter
	}{
		{"short without error", func(p []byte) (int, error) { return len(p) - 1, nil }},
		{"zero without error", func([]byte) (int, error) { return 0, nil }},
		{"partial with error", func([]byte) (int, error) { return 1, io.ErrShortWrite }},
		{"complete with error", func(p []byte) (int, error) { return len(p), errors.New("private path") }},
		{"invalid count", func(p []byte) (int, error) { return len(p) + 1, nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			err := runReleaseCheck(args, releaseReportWriter(func(p []byte) (int, error) {
				calls++
				return tc.write(p)
			}))
			if err == nil || err.Error() != "release check result unavailable" || calls != 1 {
				t.Fatal("report delivery failure not reported exactly once", err, calls)
			}
		})
	}
	if err := runReleaseCheck(args, nil); err == nil {
		t.Fatal("missing report destination accepted")
	}
	for i, raw := range [][]byte{manifest, sigs, policy, data} {
		got, err := os.ReadFile(args[i])
		if err != nil || !bytes.Equal(got, raw) {
			t.Fatal("offline inputs changed", err)
		}
	}
}
