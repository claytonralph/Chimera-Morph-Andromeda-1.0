// SPDX-License-Identifier: Apache-2.0

// Package deviceservice is what the app can ask its server over the tunnel.
//
// A request is RequestSize bytes: Prefix, a command and spaces. The server
// answers a line of JSON. Servers before 1.3.0 close the connection instead.
// It is on purpose not HTTP, so that no web page can send such a request.
package deviceservice

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"
)

const (
	Port        = 18444
	RequestSize = 32
	Prefix      = "chimera/"

	BlockOn  = "block on"
	BlockOff = "block off"
	Download = "download"
	Upload   = "upload"

	TestTime  = 8 * time.Second
	TestBytes = 256 << 20 // in each direction at most
)

// Blocking says whether ads and trackers are blocked for this device. Names is
// 0 until the server has its list.
type Blocking struct {
	On      bool   `json:"on"`
	Names   int    `json:"names"`
	Blocked uint64 `json:"blocked"`
}

// Speed is one half of a speed test.
type Speed struct {
	Busy         bool  `json:"busy,omitempty"`
	Bytes        int64 `json:"bytes,omitempty"`
	Milliseconds int64 `json:"milliseconds,omitempty"`
}

var (
	ErrOldServer = errors.New("the server does not know this yet: update it")
	ErrBusy      = errors.New("another device is testing its speed: try again in a moment")
)

// Dial opens the connection; tests replace it.
type Dial func(ctx context.Context) (net.Conn, error)

// At reaches the server at its tunnel address.
func At(server netip.Addr) Dial {
	return func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", netip.AddrPortFrom(server, Port).String())
	}
}

func ask(ctx context.Context, dial Dial, command string, limit time.Duration, answer any) (net.Conn, *bufio.Reader, error) {
	c, err := dial(ctx)
	if err != nil {
		return nil, nil, err
	}
	if err = c.SetDeadline(time.Now().Add(limit)); err == nil {
		_, err = fmt.Fprintf(c, "%-*s", RequestSize, Prefix+command)
	}
	r := bufio.NewReaderSize(c, 64<<10)
	if err == nil {
		err = readAnswer(r, answer)
	}
	if err != nil {
		c.Close()
		return nil, nil, err
	}
	return c, r, nil
}

func readAnswer(r *bufio.Reader, answer any) error {
	line, err := r.ReadSlice('\n')
	if len(line) == 0 && (errors.Is(err, io.EOF) || isReset(err)) {
		return ErrOldServer
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(line, answer)
}

// SetBlocking turns the blocking on or off for this device.
func SetBlocking(ctx context.Context, dial Dial, on bool) (Blocking, error) {
	command := BlockOff
	if on {
		command = BlockOn
	}
	var b Blocking
	c, _, err := ask(ctx, dial, command, 10*time.Second, &b)
	if err != nil {
		return b, err
	}
	return b, c.Close()
}

// Megabits measures one direction. It leaves out the first second, in which
// every connection is still speeding up.
func Megabits(ctx context.Context, dial Dial, direction string) (float64, error) {
	var s Speed
	c, r, err := ask(ctx, dial, direction, TestTime+10*time.Second, &s)
	if err != nil {
		return 0, err
	}
	defer c.Close()
	if s.Busy {
		return 0, ErrBusy
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if direction == Upload {
		return upload(c, r)
	}
	var counted, all int64
	block := make([]byte, 64<<10)
	begin := time.Now()
	from := begin
	for {
		n, err := r.Read(block)
		all += int64(n)
		if now := time.Now(); now.Sub(begin) < time.Second {
			from = now
		} else {
			counted += int64(n)
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				return 0, err
			}
			if counted < all/2 { // over within the first second or so
				return rate(all, time.Since(begin))
			}
			return rate(counted, time.Since(from))
		}
	}
}

func upload(c net.Conn, r *bufio.Reader) (float64, error) {
	block := make([]byte, 64<<10)
	_, _ = rand.Read(block)
	end := time.Now().Add(TestTime - time.Second)
	for sent := 0; sent < TestBytes && time.Now().Before(end); sent += len(block) {
		if _, err := c.Write(block); err != nil {
			return 0, err
		}
	}
	if half, ok := c.(interface{ CloseWrite() error }); ok {
		if err := half.CloseWrite(); err != nil {
			return 0, err
		}
	}
	var s Speed
	if err := readAnswer(r, &s); err != nil {
		return 0, err
	}
	return rate(s.Bytes, time.Duration(s.Milliseconds)*time.Millisecond)
}

func rate(bytes int64, in time.Duration) (float64, error) {
	if bytes <= 0 || in < 5*time.Millisecond {
		return 0, errors.New("the connection is too slow to measure")
	}
	return float64(bytes) * 8 / 1e6 / in.Seconds(), nil
}
