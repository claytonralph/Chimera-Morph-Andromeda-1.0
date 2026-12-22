// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package sessionlifecycle

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"sync"
)

// ownedLocalListener records the first underlying Close result. net/http may
// close a listener internally without returning that result to its caller.
// Local host owners can read the original result without closing twice.
type ownedLocalListener struct {
	net.Listener
	once     sync.Once
	closeErr error
}

func (l *ownedLocalListener) Close() error {
	l.once.Do(func() { l.closeErr = l.Listener.Close() })
	return l.closeErr
}

// TrackLocalListener shares closure ownership between the local HTTP server
// and its host. It is idempotent for a listener already tracked by ReserveLocal.
func TrackLocalListener(l net.Listener) net.Listener {
	if _, ok := l.(*ownedLocalListener); ok {
		return l
	}
	return &ownedLocalListener{Listener: l}
}

var ErrLocalHost = errors.New("authenticated local control host unavailable")

// LocalHost owns only the reserved loopback listener and its independent
// control credential. It confers no authority over platform resources.
type LocalHost struct {
	Listener net.Listener
	Origin   string
	Token    string
}

// ReserveLocal acquires host prerequisites before the caller acquires its
// native resources. The caller must close the listener on every exit path.
func ReserveLocal() (LocalHost, error) {
	return reserveLocal(rand.Reader, net.Listen)
}

func reserveLocal(entropy io.Reader, listen func(string, string) (net.Listener, error)) (LocalHost, error) {
	var secret [32]byte
	defer clear(secret[:])
	if _, err := io.ReadFull(entropy, secret[:]); err != nil {
		return LocalHost{}, ErrLocalHost
	}
	l, err := listen("tcp", "127.0.0.1:0")
	if err != nil || l == nil {
		if l != nil {
			_ = l.Close()
		}
		return LocalHost{}, ErrLocalHost
	}
	return LocalHost{Listener: TrackLocalListener(l), Origin: "http://" + l.Addr().String(), Token: hex.EncodeToString(secret[:])}, nil
}
