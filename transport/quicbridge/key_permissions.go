// SPDX-License-Identifier: Apache-2.0

// V11.99: validate the *opened file* rather than a path checked before loading.
// The descriptor may follow an operator-managed secret symlink, but must resolve
// to a regular file. Unix private-key contents must not be group/other readable.
// Windows DACLs are now validated against the opened file handle, fail closed.
package quicbridge

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"

	"chimera.dev/winsecret"
)

const maxTLSKeyBytes = 4 << 20

func openValidatedPrivateKey(path string) (*os.File, error) {
	if path == "" {
		return nil, errors.New("TLS private key path required")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = errors.New("TLS private key must resolve to a regular file")
	}
	if err == nil && runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		err = fmt.Errorf("TLS private key must have owner-only permissions (chmod 600 or 400): %s", path)
	}
	if err == nil {
		err = winsecret.VerifyOpenedFile(f)
	}
	if err == nil && info.Size() > maxTLSKeyBytes {
		err = errors.New("TLS private key exceeds maximum size")
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// LoadTLSKeyPair reads the private key from the same open descriptor whose mode
// was validated. This avoids a pathname re-open between validation and loading.
func LoadTLSKeyPair(certFile, keyFile string) (tls.Certificate, error) {
	f, err := openValidatedPrivateKey(keyFile)
	if err != nil {
		return tls.Certificate{}, err
	}
	defer f.Close()
	keyPEM, err := io.ReadAll(io.LimitReader(f, maxTLSKeyBytes+1))
	if err != nil {
		return tls.Certificate{}, err
	}
	if len(keyPEM) > maxTLSKeyBytes {
		return tls.Certificate{}, errors.New("TLS private key exceeds maximum size")
	}
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(certPEM, keyPEM)
}
