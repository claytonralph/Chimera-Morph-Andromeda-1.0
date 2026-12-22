// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package netguard

import "fmt"

func ResolveToolPath(name string) (string, error) {
	return "", fmt.Errorf("native Linux tool resolution unavailable: %s", name)
}
