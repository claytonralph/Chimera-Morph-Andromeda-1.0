// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package main

import (
	"encoding/json"
	"errors"
	"io"
	"time"

	"chimera.dev/chimeraapp/internal/releasecheck"
)

// This standalone command is deliberately dispatched before runtime creation
// or elevation. It has no installation or service-management side effects.
func runReleaseCheck(args []string, output io.Writer) error {
	if len(args) != 7 {
		return errors.New("usage: chimera verify-release MANIFEST SIGNATURES TRUST_POLICY ARTIFACT NAME OS ARCH")
	}
	result, err := releasecheck.Check(releasecheck.Inputs{Manifest: args[0], Signatures: args[1], Policy: args[2], Artifact: args[3], Name: args[4], OS: args[5], Arch: args[6]}, time.Now)
	if err != nil {
		return err
	}
	return writeReleaseCheckResult(output, result)
}

// A verified artifact is not a successfully delivered report. Do not
// acknowledge a short write, retry a partial report, or reveal writer errors.
func writeReleaseCheckResult(output io.Writer, result releasecheck.Result) error {
	raw, err := json.Marshal(result)
	if err == nil && !missingLocalOwner(output) {
		raw = append(raw, '\n')
		n, writeErr := output.Write(raw)
		if writeErr == nil && n == len(raw) {
			return nil
		}
	}
	return errors.New("release check result unavailable")
}
