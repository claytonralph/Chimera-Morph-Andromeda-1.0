// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Original Chimera contribution.
package platform

import (
	c "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

// linuxTunnelNetwork borrows the live TUN descriptor; the backend retains
// exclusive responsibility for its closure. No privileged operation or
// routing permission is granted by constructing this owner.
type linuxTunnelNetwork struct {
	identity linuxInterfaceIdentity
	observe  func(string) (linuxInterfaceIdentity, error)
}

var _ c.NetworkConfigurator = linuxTunnelNetwork{}

// NewLinuxTunnelNetwork binds the ordinary executor to the descriptor and
// interface identity observed at acquisition, before backend startup.
func NewLinuxTunnelNetwork(name string, file *os.File) (c.NetworkConfigurator, error) {
	owner, err := newLinuxTunnelNetwork(name, func() (string, error) {
		return liveLinuxTUNName(file)
	}, observeLinuxInterface)
	if err != nil {
		return nil, err
	}
	return owner, nil
}

func liveLinuxTUNName(file *os.File) (string, error) {
	if file == nil {
		return "", errLinuxInterfaceIdentity
	}
	sc, err := file.SyscallConn()
	if err != nil {
		return "", errLinuxInterfaceIdentity
	}
	ifr, err := unix.NewIfreq("")
	if err != nil {
		return "", errLinuxInterfaceIdentity
	}
	var ioctlErr error
	if err := sc.Control(func(fd uintptr) {
		ioctlErr = unix.IoctlIfreq(int(fd), unix.TUNGETIFF, ifr)
	}); err != nil || ioctlErr != nil || ifr.Uint16()&unix.IFF_TUN == 0 || ifr.Uint16()&unix.IFF_TAP != 0 {
		return "", errLinuxInterfaceIdentity
	}
	return ifr.Name(), nil
}

func newLinuxTunnelNetwork(name string, descriptorName func() (string, error), observe func(string) (linuxInterfaceIdentity, error)) (*linuxTunnelNetwork, error) {
	if !gatewayInterfaceName(name) || name == "lo" || descriptorName == nil || observe == nil {
		return nil, errLinuxInterfaceIdentity
	}
	read := func() (linuxInterfaceIdentity, error) {
		before, err := descriptorName()
		if err != nil || before != name {
			return linuxInterfaceIdentity{}, errLinuxInterfaceIdentity
		}
		id, err := observe(name)
		if err != nil || id.name != name || id.index <= 0 || id.namespaceInode == 0 {
			return linuxInterfaceIdentity{}, errLinuxInterfaceIdentity
		}
		after, err := descriptorName()
		if err != nil || after != name {
			return linuxInterfaceIdentity{}, errLinuxInterfaceIdentity
		}
		return id, nil
	}
	original, err := read()
	if err != nil {
		return nil, err
	}
	var mu sync.Mutex
	retired := false
	checked := func(request string) (linuxInterfaceIdentity, error) {
		mu.Lock()
		defer mu.Unlock()
		if retired || request != name {
			return linuxInterfaceIdentity{}, errLinuxInterfaceIdentity
		}
		id, err := read()
		if err != nil || id != original {
			retired = true
			return linuxInterfaceIdentity{}, errLinuxInterfaceIdentity
		}
		return id, nil
	}
	return &linuxTunnelNetwork{identity: original, observe: checked}, nil
}

func (n linuxTunnelNetwork) ConfigureNetwork(plan c.NetworkPlan) (func() error, error) {
	return configureLinuxOwnedNetwork(plan, n.identity, n.observe)
}
