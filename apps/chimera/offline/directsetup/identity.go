// SPDX-License-Identifier: Apache-2.0

//go:build linux || windows

// Original Chimera contribution.
package directsetup

import (
	profilecompat "chimera.dev/configengine/profile"
	"errors"
)

func decodeLocalIdentity(raw []byte) (string, error) {
	// Exactly one canonical base64 key, with one optional trailing LF.
	if len(raw) == 45 && raw[44] == '\n' {
		raw = raw[:44]
	}
	if len(raw) != 44 {
		return "", errors.New("invalid private identity record")
	}
	private := string(raw)
	if _, err := PublicKeyForPrivate(private); err != nil {
		return "", errors.New("invalid private identity record")
	}
	return private, nil
}

// CreateLocalIdentity publishes a new identity without replacing an
// existing record. Only the public identity is returned to the caller.
func CreateLocalIdentity(path string) (string, error) {
	if err := validateLocalIdentityPath(path); err != nil {
		return "", err
	}
	pair, err := profilecompat.GenerateKeyPair()
	if err != nil {
		return "", errors.New("identity generation failed")
	}
	if err := PublishPrivateProfile(path, pair.PrivateKey, ReadLocalIdentity, nil); err != nil {
		return "", err
	}
	return pair.PublicKey, nil
}

func LocalPublicIdentity(path string) (string, error) {
	private, err := ReadLocalIdentity(path)
	if err != nil {
		return "", err
	}
	return PublicKeyForPrivate(private)
}
