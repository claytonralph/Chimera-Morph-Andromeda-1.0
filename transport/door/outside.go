// SPDX-License-Identifier: Apache-2.0

package door

import (
	"sync/atomic"
	"syscall"
)

// On Android every connection of the phone goes into the tunnel, the tunnel's
// own ones included, unless the system is asked for each socket. The app sets
// how to ask; everywhere else routes take care of it.
var outside atomic.Pointer[func(fd uintptr) error]

// SetOutside installs how a socket gets its way outside the tunnel.
func SetOutside(ask func(fd uintptr) error) { outside.Store(&ask) }

// OutsideControl belongs on every socket that talks to the server directly.
func OutsideControl(_, _ string, c syscall.RawConn) error {
	ask := outside.Load()
	if ask == nil {
		return nil
	}
	var err error
	if e := c.Control(func(fd uintptr) { err = (*ask)(fd) }); e != nil {
		return e
	}
	return err
}
