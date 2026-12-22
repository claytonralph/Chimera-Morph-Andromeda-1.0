// SPDX-License-Identifier: Apache-2.0

//go:build !windows

// Package winsecret validates Windows private-key ACLs on opened handles.
package winsecret

import "os"

// VerifyOpenedFile is a no-op on Unix; callers enforce Unix mode bits.
func VerifyOpenedFile(*os.File) error { return nil }
