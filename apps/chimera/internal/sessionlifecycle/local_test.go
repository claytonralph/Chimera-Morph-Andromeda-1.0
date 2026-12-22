// SPDX-License-Identifier: Apache-2.0

package sessionlifecycle

import (
	"bytes"
	"encoding/hex"
	"errors"
	"net"
	"testing"
)

func TestReserveLocalHost(t *testing.T) {
	a, err := ReserveLocal()
	if err != nil {
		t.Fatal(err)
	}
	defer a.Listener.Close()
	b, err := ReserveLocal()
	if err != nil {
		t.Fatal(err)
	}
	defer b.Listener.Close()
	for _, h := range []LocalHost{a, b} {
		addr, ok := h.Listener.Addr().(*net.TCPAddr)
		if !ok || !addr.IP.Equal(net.IPv4(127, 0, 0, 1)) || addr.Port == 0 || h.Origin != "http://"+addr.String() {
			t.Fatal("local listener scope changed")
		}
		if raw, err := hex.DecodeString(h.Token); err != nil || len(raw) != 32 {
			t.Fatal("invalid local credential")
		}
	}
	if a.Token == b.Token || a.Origin == b.Origin {
		t.Fatal("independent reservations shared identity")
	}
}

func TestReservationFailureDoesNotPublishHost(t *testing.T) {
	calls := 0
	listen := func(string, string) (net.Listener, error) {
		calls++
		return nil, errors.New("fixture listener unavailable")
	}
	if h, err := reserveLocal(bytes.NewReader([]byte{1}), listen); !errors.Is(err, ErrLocalHost) || h != (LocalHost{}) || calls != 0 {
		t.Fatal("entropy failure admitted listener")
	}
	if h, err := reserveLocal(bytes.NewReader(make([]byte, 32)), listen); !errors.Is(err, ErrLocalHost) || h != (LocalHost{}) || calls != 1 {
		t.Fatal("listener failure admitted host")
	}
}

func TestReservationClosesPartialListener(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	h, err := reserveLocal(bytes.NewReader(make([]byte, 32)), func(string, string) (net.Listener, error) {
		return l, errors.New("fixture partial reservation")
	})
	if !errors.Is(err, ErrLocalHost) || h != (LocalHost{}) {
		t.Fatal("partial listener admitted")
	}
	if err := l.Close(); !errors.Is(err, net.ErrClosed) {
		t.Fatal("partial listener not closed", err)
	}
}
