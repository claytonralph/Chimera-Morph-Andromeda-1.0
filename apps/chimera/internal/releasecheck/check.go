// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
// Package releasecheck composes the existing release verifier with local,
// explicitly selected files. It does not install or activate anything.
package releasecheck

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	"chimera.dev/releaseverify"
)

const inputLimit = 64 << 10

var ErrInput = errors.New("invalid or unavailable release check input")

type keyRecord struct {
	ID     string `json:"key_id"`
	Public string `json:"public_key"`
}
type policyRecord struct {
	Product            string      `json:"product"`
	Channel            string      `json:"channel"`
	Keys               []keyRecord `json:"keys"`
	Threshold          int         `json:"threshold"`
	Floor              uint64      `json:"floor"`
	MaxValiditySeconds int64       `json:"max_validity_seconds"`
}
type signatureRecord struct {
	ID    string `json:"key_id"`
	Value string `json:"signature"`
}

// Paths are selected by the operator, never by the manifest. Policy must be
// supplied independently of the candidate. A result is advisory, not authority.
type Inputs struct {
	Manifest, Signatures, Policy, Artifact string
	Name, OS, Arch                         string
}
type Result struct {
	Scope             string                 `json:"scope"`
	Version           string                 `json:"version"`
	Sequence          uint64                 `json:"sequence"`
	ManifestSHA256    string                 `json:"manifest_sha256"`
	Artifact          releaseverify.Artifact `json:"artifact"`
	InstallAuthorized bool                   `json:"install_authorized"`
}

// Compact canonical local JSON rejects duplicate, missing, reordered and
// unknown fields while permitting ordinary formatting whitespace.
func decodeLocal(raw []byte, target any) error {
	var compact bytes.Buffer
	if len(raw) == 0 || len(raw) > inputLimit || json.Compact(&compact, raw) != nil || json.Unmarshal(raw, target) != nil {
		return ErrInput
	}
	canonical, err := json.Marshal(target)
	if err != nil || !bytes.Equal(compact.Bytes(), canonical) {
		return ErrInput
	}
	return nil
}

func exactHex(s string, size int) ([]byte, bool) {
	if len(s) != size*2 {
		return nil, false
	}
	b, err := hex.DecodeString(s)
	return b, err == nil && hex.EncodeToString(b) == s
}

func readPolicy(raw []byte, now time.Time) (releaseverify.Policy, error) {
	var r policyRecord
	if decodeLocal(raw, &r) != nil || len(r.Keys) == 0 || len(r.Keys) > releaseverify.MaxSignatures || r.MaxValiditySeconds <= 0 || r.MaxValiditySeconds > int64((1<<63-1)/time.Second) {
		return releaseverify.Policy{}, ErrInput
	}
	p := releaseverify.Policy{Product: r.Product, Channel: r.Channel, Threshold: r.Threshold, Floor: r.Floor, Now: now, MaxValidity: time.Duration(r.MaxValiditySeconds) * time.Second, Keys: make(map[string]ed25519.PublicKey)}
	for _, key := range r.Keys {
		b, ok := exactHex(key.Public, ed25519.PublicKeySize)
		if !ok || key.ID == "" || p.Keys[key.ID] != nil {
			return releaseverify.Policy{}, ErrInput
		}
		p.Keys[key.ID] = ed25519.PublicKey(b)
	}
	return p, nil
}

func readSignatures(raw []byte) ([]releaseverify.Signature, error) {
	var records []signatureRecord
	if decodeLocal(raw, &records) != nil || len(records) == 0 || len(records) > releaseverify.MaxSignatures {
		return nil, ErrInput
	}
	out := make([]releaseverify.Signature, 0, len(records))
	seen := make(map[string]bool)
	for _, r := range records {
		b, ok := exactHex(r.Value, ed25519.SignatureSize)
		if !ok || r.ID == "" || seen[r.ID] {
			return nil, ErrInput
		}
		seen[r.ID] = true
		out = append(out, releaseverify.Signature{KeyID: r.ID, Value: b})
	}
	return out, nil
}

// Regular local files only. This is not a secure immutable staging adapter;
// the caller must keep these operator-selected files stable during checking.
func openRegular(path string, limit int64) (*os.File, os.FileInfo, error) {
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Size() <= 0 || before.Size() > limit {
		return nil, nil, ErrInput
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, ErrInput
	}
	after, err := f.Stat()
	if err != nil || !after.Mode().IsRegular() || !os.SameFile(before, after) || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		f.Close()
		return nil, nil, ErrInput
	}
	return f, after, nil
}

func unchanged(f *os.File, before os.FileInfo) bool {
	after, err := f.Stat()
	return err == nil && os.SameFile(before, after) && before.Size() == after.Size() && before.ModTime().Equal(after.ModTime())
}

func readLocal(path string, limit int64) (b []byte, retErr error) {
	f, info, err := openRegular(path, limit)
	if err != nil {
		return nil, err
	}
	defer func() {
		if f.Close() != nil && retErr == nil {
			b = nil
			retErr = ErrInput
		}
	}()
	b, err = io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) != info.Size() || !unchanged(f, info) {
		return nil, ErrInput
	}
	return b, nil
}

// Check authenticates the manifest against the separately selected policy,
// then hashes the exact selected artifact. It never writes files or launches
// processes. The caller supplies its clock; no trusted time/floor is provisioned.
func Check(in Inputs, now func() time.Time) (result Result, retErr error) {
	if now == nil || in.Name == "" || in.OS == "" || in.Arch == "" {
		return Result{}, ErrInput
	}
	policyBytes, err := readLocal(in.Policy, inputLimit)
	if err != nil {
		return Result{}, err
	}
	p, err := readPolicy(policyBytes, now())
	if err != nil {
		return Result{}, err
	}
	manifest, err := readLocal(in.Manifest, releaseverify.MaxManifestBytes)
	if err != nil {
		return Result{}, err
	}
	signatureBytes, err := readLocal(in.Signatures, inputLimit)
	if err != nil {
		return Result{}, err
	}
	sigs, err := readSignatures(signatureBytes)
	if err != nil {
		return Result{}, err
	}
	v, err := releaseverify.Verify(manifest, sigs, p)
	if err != nil {
		return Result{}, err
	}
	a, err := v.Artifact(in.Name, in.OS, in.Arch)
	if err != nil {
		return Result{}, err
	}
	f, info, err := openRegular(in.Artifact, a.Size)
	if err != nil {
		return Result{}, err
	}
	defer func() {
		if f.Close() != nil && retErr == nil {
			result = Result{}
			retErr = ErrInput
		}
	}()
	if info.Size() != a.Size {
		return Result{}, releaseverify.ErrArtifact
	}
	if err := v.VerifyArtifact(in.Name, in.OS, in.Arch, f); err != nil {
		return Result{}, err
	}
	if !unchanged(f, info) {
		return Result{}, releaseverify.ErrArtifact
	}
	// Recheck the same manifest and supplied trust snapshot at completion so
	// a candidate that expired while hashing is not reported as current.
	p.Now = now()
	fresh, err := releaseverify.Verify(manifest, sigs, p)
	if err != nil {
		return Result{}, err
	}
	digest := fresh.ManifestDigest()
	return Result{Scope: "offline_manifest_and_artifact_check", Version: fresh.Version(), Sequence: fresh.Sequence(), ManifestSHA256: hex.EncodeToString(digest[:]), Artifact: a, InstallAuthorized: false}, nil
}
