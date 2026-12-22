// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package sessionlifecycle

import (
	"context"
	"errors"
	"net/http"
	"time"
)

var ErrUnexpectedLocalStop = errors.New("local application server stopped before owner shutdown")

// ShutdownHTTP drains the existing HTTP server within the caller's shutdown
// budget. If draining fails, close its connections and retain the error. This
// does not assert that any separately owned native or storage resource is clean.
func ShutdownHTTP(server *http.Server, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		return errors.Join(err, server.Close())
	}
	return nil
}
