// SPDX-License-Identifier: Apache-2.0

package profile

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
)

type KeyPair struct {
	PrivateKey string "json:\"private_key\""
	PublicKey  string "json:\"public_key\""
}

func GenerateKeyPair() (KeyPair, error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return KeyPair{}, err
	}
	return KeyPair{
		PrivateKey: base64.StdEncoding.EncodeToString(key.Bytes()),
		PublicKey:  base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()),
	}, nil
}
