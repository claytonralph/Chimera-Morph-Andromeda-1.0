// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Original Chimera contribution.
package servercli

import (
	"chimera.dev/chimeraapp/offline/directsetup"
	profilecompat "chimera.dev/chimeraapp/offline/profileimport"
	"errors"
)

var ErrPublicationUncertain = directsetup.ErrPublicationUncertain

func PublishProfile(path, profile string) error {
	return PublishProfileTransaction(path, profile, nil)
}

func PublishProfileTransaction(path, profile string, step func(string) error) error {
	cfg, err := profilecompat.ValidateApplicationProfile(profile)
	if err != nil || ValidateGatewayProfile(cfg) != nil {
		return errors.New("ordinary enrolled profile rejected")
	}
	return directsetup.PublishPrivateProfile(path, profile, func(path string) (string, error) {
		raw, _, err := LoadValidatedProfile(path)
		return raw, err
	}, step)
}
