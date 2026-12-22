// SPDX-License-Identifier: Apache-2.0

package quicbridge

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestV1199TLSKeySymlinkLoadsFromValidatedDescriptor(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	leaf, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "chimera-test"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
	}, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "chimera-test"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
	}, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	realKey, certFile := filepath.Join(dir, "secret.pem"), filepath.Join(dir, "cert.pem")
	if err = os.WriteFile(realKey, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf}), 0644); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		t.Skip("Windows symlink and ACL semantics require a native host test")
	}
	secretLink := filepath.Join(dir, "secret-current.pem")
	if err = os.Symlink(realKey, secretLink); err != nil {
		t.Fatal(err)
	}
	pair, err := LoadTLSKeyPair(certFile, secretLink)
	if err != nil {
		t.Fatalf("failed to load a secure secret mount symlink: %v", err)
	}
	if pair.PrivateKey == nil || len(pair.Certificate) != 1 {
		t.Fatal("invalid loaded certificate")
	}
	if err = os.Chmod(realKey, 0644); err != nil {
		t.Fatal(err)
	}
	if err = ValidatePrivateKeyFile(secretLink); err == nil {
		t.Fatal("insecure symlink target accepted")
	}
	if _, err = LoadTLSKeyPair(certFile, secretLink); err == nil {
		t.Fatal("insecure private key loaded")
	}
}
