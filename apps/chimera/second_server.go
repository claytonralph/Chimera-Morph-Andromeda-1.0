// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"strings"

	profilecompat "chimera.dev/chimeraapp/offline/profileimport"
)

// Two servers in a row: with a second server chosen in the settings, every
// connection goes through the selected server to the second one, and from there
// to the internet. If that cannot be done there is no connection: one server
// less than asked for must never go unnoticed.

var errSecondServer = errors.New("profiles cannot name a second server; choose it in Settings")

// withSecondServer returns the profile to connect with, the profile whose
// server the computer then talks to, and the second server's name.
func (a *appServer) withSecondServer(config string) (joined, inside, name string, err error) {
	if a.joinServers == nil {
		return config, config, "", nil
	}
	if a.joinServers(config, "") != config {
		return "", "", "", errSecondServer
	}
	name = a.loadSettings().SecondServer
	if name == "" {
		return config, config, "", nil
	}
	first, err := profilecompat.ParseConfig(config)
	if err != nil {
		return config, config, "", nil // the connection itself reports it
	}
	for _, p := range a.savedServers() {
		if p.Name != name {
			continue
		}
		second, err := profilecompat.ParseConfig(p.Config)
		if err != nil {
			return "", "", "", errors.New("the profile of your second server, " + name + ", cannot be used")
		}
		if serverIdentity(first) == serverIdentity(second) {
			return "", "", "", errors.New(name + " is your second server already. Select another server to go through first, or choose another second server in Settings")
		}
		return a.joinServers(config, p.Config), p.Config, name, nil
	}
	return "", "", "", errors.New("your second server, " + strings.TrimSpace(name) + ", is not among your saved servers any more. Choose another one in Settings, or None")
}
