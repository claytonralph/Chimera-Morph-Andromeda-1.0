// SPDX-License-Identifier: Apache-2.0

// Package configstorefs contains platform-specific configuration storage.
package configstorefs

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
)

var (
	ErrUnsafe = errors.New("unsafe configuration storage path or permissions")
	ErrBusy   = errors.New("configuration storage already owned")
	ErrLimit  = errors.New("configuration storage record exceeds limit")
)

// verifyPublication compares the exact bounded record through the already
// opened publication handle. It is not a durability or authenticity proof.
func verifyPublication(r io.Reader, expected []byte) error {
	actual, err := readBoundedRecord(r, len(expected))
	defer clear(actual)
	if err != nil {
		return err
	}
	if !bytes.Equal(actual, expected) {
		return errors.New("configuration publication readback mismatch")
	}
	return nil
}

// readOwnedRecord releases the read handle exactly once. A failed close is
// reported even after a successful read; partial data is not returned.
func observedRecordError(err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: observed record access or closure failed: %v", ErrUnsafe, err)
	}
	return err
}

// closeOnce retires a locally owned handle without retrying a failed close.
// The first call returns its error; later calls must not duplicate it.
func closeOnce(closeOwner func() error) func() error {
	return func() error {
		if closeOwner == nil {
			return nil
		}
		close := closeOwner
		closeOwner = nil
		return close()
	}
}

// discardStage is called only for a stage that has not been successfully moved.
// Absence is an acceptable cleanup outcome; all other errors are preserved.
func discardStage(remove func() error) error {
	err := remove()
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

func readOwnedRecord(r io.ReadCloser, limit int, validate func() error) (data []byte, err error) {
	defer func() {
		err = errors.Join(err, r.Close())
		// An acquired record handle establishes presence. A later missing-file
		// error is an ownership/read failure, not permission to create a record.
		err = observedRecordError(err)
		if err != nil {
			clear(data)
			data = nil
		}
	}()
	if err = validate(); err != nil {
		return nil, err
	}
	return readBoundedRecord(r, limit)
}

// A byte limit alone cannot bound repeated empty reads from a faulty local
// stream. This checks the reader contract, not OS-level blocking deadlines.
type recordReader struct {
	reader io.Reader
	empty  int
}

func (r *recordReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	if n < 0 || n > len(p) {
		return 0, errors.New("invalid configuration record read count")
	}
	if n > 0 {
		r.empty = 0
	} else if err == nil && len(p) > 0 {
		r.empty++
		if r.empty >= 100 {
			return 0, io.ErrNoProgress
		}
	}
	return n, err
}

func readBoundedRecord(r io.Reader, limit int) ([]byte, error) {
	if r == nil || limit < 0 || limit > 2<<20 {
		return nil, ErrUnsafe
	}
	data, err := io.ReadAll(io.LimitReader(&recordReader{reader: r}, int64(limit)+1))
	if err == nil && len(data) > limit {
		err = ErrLimit
	}
	if err != nil {
		clear(data)
		return nil, err
	}
	return data, nil
}
