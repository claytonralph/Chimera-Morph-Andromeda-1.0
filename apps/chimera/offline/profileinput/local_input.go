// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package profileinput

import (
	"errors"
	"io"
)

// A size limit alone does not bound repeated empty reads from a faulty local
// stream. Validate the reader contract before io.ReadAll consumes its result.
// This does not impose a deadline on a blocking operating-system pipe.
type localInputReader struct {
	input io.Reader
	empty int
}

func (r *localInputReader) Read(p []byte) (int, error) {
	n, err := r.input.Read(p)
	if n < 0 || n > len(p) {
		return 0, errors.New("invalid local input read count")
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

// Read one bounded offline document. Return no partial data on error.
func ReadBoundedLocalInput(input io.Reader, limit int) ([]byte, error) {
	if MissingLocalOwner(input) || limit <= 0 || limit > MaxProfileBytes {
		return nil, errors.New("invalid local input")
	}
	raw, err := io.ReadAll(io.LimitReader(&localInputReader{input: input}, int64(limit)+1))
	if err != nil || len(raw) > limit {
		clear(raw)
		if err != nil {
			return nil, err
		}
		return nil, errors.New("local input exceeds limit")
	}
	return raw, nil
}
