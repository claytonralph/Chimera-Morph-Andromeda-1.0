//go:build !windows

// SPDX-License-Identifier: Apache-2.0

package tlsbridge

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func TestCredentialFiles(t *testing.T) {
	f := credentials(t)
	dir := t.TempDir()
	cert, key, ca := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"), filepath.Join(dir, "ca.pem")
	write := func(p, typ string, b []byte, mode os.FileMode) {
		t.Helper()
		if e := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b}), mode); e != nil {
			t.Fatal(e)
		}
	}
	der, e := x509.MarshalPKCS8PrivateKey(f.server.PrivateKey)
	if e != nil {
		t.Fatal(e)
	}
	write(cert, "CERTIFICATE", f.server.Certificate[0], 0644)
	write(key, "PRIVATE KEY", der, 0600)
	write(ca, "CERTIFICATE", f.caDER, 0644)
	if _, _, e = LoadCredentials(cert, key, ca); e != nil {
		t.Fatal(e)
	}
	link := filepath.Join(dir, "secret-link")
	if e = os.Symlink(key, link); e != nil {
		t.Fatal(e)
	}
	if _, _, e = LoadCredentials(cert, link, ca); e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(key, 0644); e != nil {
		t.Fatal(e)
	}
	if _, _, e = LoadCredentials(cert, link, ca); e == nil {
		t.Fatal("unsafe key via symlink accepted")
	}
	if e = os.Chmod(key, 0600); e != nil {
		t.Fatal(e)
	}
	if _, _, e = LoadCredentials(cert, dir, ca); e == nil {
		t.Fatal("directory accepted")
	}
	if e = os.WriteFile(ca, []byte("not a CA"), 0644); e != nil {
		t.Fatal(e)
	}
	if _, _, e = LoadCredentials(cert, key, ca); e == nil {
		t.Fatal("invalid trust bundle accepted")
	}
}
