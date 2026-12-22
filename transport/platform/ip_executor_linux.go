// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Original Chimera contribution.
package platform

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

var errLinuxIPTrust = errors.New("trusted platform executable unavailable or changed")

const linuxIPOutputLimit = 64 << 10

// Platform owns its native executor independently of Netguard. Restrict this
// resolver to iproute2 and read-only gateway inspection, with the same root-owned path policy used by Netguard.
// No inherited PATH, locale, loader or language runtime environment is used.
type linuxExecutableInfo struct {
	mode   os.FileMode
	uid    uint32
	device uint64
	inode  uint64
}

func inspectLinuxExecutablePath(path string) (linuxExecutableInfo, error) {
	info, err := os.Stat(path)
	if err != nil {
		return linuxExecutableInfo{}, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat == nil {
		return linuxExecutableInfo{}, errLinuxIPTrust
	}
	return linuxExecutableInfo{mode: info.Mode(), uid: stat.Uid, device: uint64(stat.Dev), inode: stat.Ino}, nil
}

func trustedLinuxToolExecutable(name, path string, resolve func(string) (string, error), inspect func(string) (linuxExecutableInfo, error)) (string, linuxExecutableInfo, error) {
	if name != "ip" && name != "nft" {
		return "", linuxExecutableInfo{}, errLinuxIPTrust
	}
	if resolve == nil || inspect == nil || !filepath.IsAbs(path) {
		return "", linuxExecutableInfo{}, errLinuxIPTrust
	}
	resolved, err := resolve(path)
	if err != nil || !filepath.IsAbs(resolved) || filepath.Clean(resolved) != resolved || filepath.Base(resolved) != name {
		return "", linuxExecutableInfo{}, errLinuxIPTrust
	}
	info, err := inspect(resolved)
	if err != nil || !info.mode.IsRegular() || info.mode.Perm()&0111 == 0 || info.mode.Perm()&0022 != 0 || info.uid != 0 || info.inode == 0 {
		return "", linuxExecutableInfo{}, errLinuxIPTrust
	}
	for dir := filepath.Dir(resolved); ; dir = filepath.Dir(dir) {
		parent, err := inspect(dir)
		if err != nil || !parent.mode.IsDir() || parent.mode.Perm()&0022 != 0 || parent.uid != 0 {
			return "", linuxExecutableInfo{}, errLinuxIPTrust
		}
		if dir == "/" {
			break
		}
	}
	return resolved, info, nil
}

// Limit captured output without stopping pipe drainage. Truncation is a
// failure, not an empty route inventory or a successful mutation receipt.
type linuxIPOutput struct {
	mu       sync.Mutex
	data     bytes.Buffer
	overflow bool
}

func (o *linuxIPOutput) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	room := linuxIPOutputLimit - o.data.Len()
	if len(p) > room {
		o.overflow = true
		_, _ = o.data.Write(p[:room])
	} else {
		_, _ = o.data.Write(p)
	}
	return len(p), nil
}

var _ io.Writer = (*linuxIPOutput)(nil)

func newTrustedLinuxIPRunner() (LinuxIPRunner, error) {
	return newTrustedLinuxToolRunner("ip")
}

// Only fixed, internal platform operations use this resolver.
func newTrustedLinuxToolRunner(name string) (LinuxIPRunner, error) {
	return newTrustedLinuxToolRunnerInput(name, "")
}

// Stdin is only used internally for bounded, generated policy documents.
func newTrustedLinuxToolRunnerInput(name, input string) (LinuxIPRunner, error) {
	if len(input) > linuxIPOutputLimit || (input != "" && name != "nft") {
		return nil, errLinuxIPTrust
	}
	if name != "ip" && name != "nft" {
		return nil, errLinuxIPTrust
	}
	for _, dir := range []string{"/usr/sbin", "/sbin", "/usr/bin"} {
		candidate := filepath.Join(dir, name)
		path, identity, err := trustedLinuxToolExecutable(name, candidate, filepath.EvalSymlinks, inspectLinuxExecutablePath)
		if err != nil {
			continue
		}
		return pinLinuxIPRunner(path, identity, func(path string) (string, linuxExecutableInfo, error) {
			return trustedLinuxToolExecutable(name, path, filepath.EvalSymlinks, inspectLinuxExecutablePath)
		}, func(path string, args ...string) (string, error) { return executeLinuxTool(path, input, args...) }), nil
	}
	return nil, errLinuxIPTrust
}

// Refuse later invocations after a changed trust observation. This narrows
// executable replacement races but is not an atomic kernel execution lease.
func pinLinuxIPRunner(path string, original linuxExecutableInfo, check func(string) (string, linuxExecutableInfo, error), execute func(string, ...string) (string, error)) LinuxIPRunner {
	var mu sync.Mutex
	retired := false
	return func(args ...string) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		if retired {
			return "", errLinuxIPTrust
		}
		same := func() bool {
			resolved, current, err := check(path)
			return err == nil && resolved == path && current == original
		}
		if !same() {
			retired = true
			return "", errLinuxIPTrust
		}
		out, err := execute(path, args...)
		if !same() {
			retired = true
			return "", errors.Join(err, errLinuxIPTrust)
		}
		return out, err
	}
}

func executeLinuxTool(path, input string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Stdin = strings.NewReader(input)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C"}
	cmd.WaitDelay = time.Second
	var out linuxIPOutput
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	if out.overflow {
		return "", errors.Join(errors.New("platform tool output exceeded limit"), err)
	}
	if err != nil {
		return "", fmt.Errorf("platform tool operation failed: %w", err)
	}
	return strings.TrimSpace(out.data.String()), nil
}
