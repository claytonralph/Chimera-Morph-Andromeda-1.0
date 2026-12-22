// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strings"

	"chimera.dev/awgadapter"
)

// runRecover puts the computer's networking back after an interrupted
// full-tunnel session: original DNS, routes, and no kill switch. It refuses
// while a Chimera tunnel exists, because removing the kill switch under a
// live session would let traffic leave outside the tunnel.
func runRecover(args []string, out io.Writer) error {
	if len(args) != 0 {
		return errors.New("usage: chimera recover")
	}
	if runtime.GOOS == "linux" && os.Geteuid() != 0 {
		return errors.New("run as root: sudo ./chimera recover")
	}
	if runtime.GOOS == "windows" && !isElevated() {
		return errors.New("run from an administrator terminal: chimera.exe recover")
	}
	if ifaces, err := net.Interfaces(); err == nil {
		for _, i := range ifaces {
			if strings.EqualFold(i.Name, "Chimera") || strings.HasPrefix(strings.ToLower(i.Name), "chimera") {
				return fmt.Errorf("a Chimera tunnel (%s) is still up; press OFF or close Chimera first", i.Name)
			}
		}
	}
	err := awgadapter.RecoverHost(func(level, format string, a ...any) { fmt.Fprintf(out, format+"\n", a...) })
	if err == nil {
		fmt.Fprintln(out, "Networking restored.")
	}
	return err
}
