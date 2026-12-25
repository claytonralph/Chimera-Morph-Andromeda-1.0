// SPDX-License-Identifier: Apache-2.0

package devicepolicy

import (
	"crypto/rand"
	"errors"
	"io"
	"math"
	"math/big"
	"time"
)

const (
	MobilityPreparing  = "preparing"
	MobilityReady      = "ready"
	MobilityProbing    = "probing"
	MobilityPending    = "pending"
	MobilityConfirmed  = "confirmed"
	MobilityTimedOut   = "timed_out"
	MobilityRolledBack = "rolled_back"
	MobilityAborted    = "aborted"
	MobilityRejected   = "rejected"
	MobilityFailed     = "failed"
)

func MobilityTerminal(state string) bool {
	switch state {
	case MobilityFailed, MobilityTimedOut, MobilityRolledBack, MobilityAborted, MobilityRejected:
		return true
	}
	return false
}

// RandomIndex uses injected cryptographic entropy for deterministic error testing.
func RandomIndex(indices []int, entropy io.Reader) (int, error) {
	if len(indices) == 0 {
		return -1, errors.New("no eligible hopping targets")
	}
	if entropy == nil {
		entropy = rand.Reader
	}
	n, err := rand.Int(entropy, big.NewInt(int64(len(indices))))
	if err != nil {
		return -1, err
	}
	return indices[int(n.Int64())], nil
}
func Jitter(base time.Duration, entropy io.Reader) (time.Duration, error) {
	if base <= 0 {
		return 0, errors.New("nonpositive hop delay")
	}
	if entropy == nil {
		entropy = rand.Reader
	}
	maxJitter := base / 5
	// Reject unrepresentable timer intervals before consulting entropy.
	if int64(base) > math.MaxInt64-int64(maxJitter) {
		return 0, errors.New("hop jitter duration overflow")
	}
	n, err := rand.Int(entropy, big.NewInt(int64(maxJitter)+1))
	if err != nil {
		return 0, err
	}
	return base + time.Duration(n.Int64()), nil
}
