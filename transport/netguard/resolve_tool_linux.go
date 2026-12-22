// SPDX-License-Identifier: Apache-2.0

package netguard

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// ResolveToolPath ignores PATH in privileged execution. Use only standard
// root-controlled locations, and reject writable or unexpected executables.
func ResolveToolPath(name string) (string, error) {
	var candidates []string
	switch name {
	case "nft":
		candidates = []string{"/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"}
	case "ip":
		candidates = []string{"/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip"}
	case "resolvectl":
		candidates = []string{"/usr/bin/resolvectl", "/bin/resolvectl"}
	default:
		return "", fmt.Errorf("unapproved privileged command %q", name)
	}
	for _, candidate := range candidates {
		resolved, err := filepath.EvalSymlinks(candidate)
		if err != nil {
			continue
		}
		st, err := os.Stat(resolved)
		if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0111 == 0 || st.Mode().Perm()&0022 != 0 {
			continue
		}
		owner, ok := st.Sys().(*syscall.Stat_t)
		if !ok || owner.Uid != 0 {
			continue
		}
		// Reject writable parent directories (allow symlinked /bin -> /usr/bin).
		trusted := true
		for dir := filepath.Dir(resolved); dir != "/"; dir = filepath.Dir(dir) {
			di, err := os.Stat(dir)
			if err != nil || !di.IsDir() || di.Mode().Perm()&0022 != 0 {
				trusted = false
				break
			}
			do, ok := di.Sys().(*syscall.Stat_t)
			if !ok || do.Uid != 0 {
				trusted = false
				break
			}
		}
		if trusted {
			return resolved, nil
		}
	}
	return "", fmt.Errorf("trusted %s binary not present in standard root-owned paths", name)
}
