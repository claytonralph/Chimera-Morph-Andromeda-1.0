#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build-only bridge for the MIT quic-go module. Verify upstream first, never
edit the module cache.

quic-go builds its TLS handshake with crypto/tls, so every QUIC connection
Chimera dials would carry Go's ClientHello. This copies the pinned, checksum
verified module out of the Go module cache and adds two small hooks, then
points the local go.work at the copy (do not commit that edit):

  * quic.SetClientTLS: a hook that may supply the client side of the TLS
    handshake (Chimera's transport/quicbridge uses it to send Chrome's
    ClientHello). With no hook, or when the hook returns nil, crypto/tls is
    used exactly as upstream.
  * quic.SetInitialConnectionIDLength: a fixed length for the destination
    connection ID of a client's first Initial packet (browsers use 8 bytes;
    upstream picks a random length from 8 to 20).

It also fixes one upstream bug: quic-go splits a client's ClientHello
around its SNI and ECH extensions, and sorts those cuts with a comparison
that ignores an unused cut on its right. A ClientHello with an ECH offer
but no SNI (as a browser sends to an IP address) left the unused cut first,
and the client then never sent its first packet.

Nothing else in quic-go changes. The server side is untouched.
"""
import hashlib
import json
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
MODULE = "github.com/quic-go/quic-go"
VERSION = "v0.59.1"

HANDSHAKE_HOOK = '''// Chimera build-time addition (tools/prepare_quic.py); not upstream quic-go.

package handshake

import (
	"context"
	"crypto/tls"
	"sync/atomic"
)

// TLSQUICConn is the part of *tls.QUICConn that the crypto setup uses.
type TLSQUICConn interface {
	Start(context.Context) error
	NextEvent() tls.QUICEvent
	HandleData(tls.QUICEncryptionLevel, []byte) error
	SetTransportParameters([]byte)
	SendSessionTicket(tls.QUICSessionTicketOptions) error
	StoreSession(*tls.SessionState) error
	ConnectionState() tls.ConnectionState
	Close() error
}

type tlsQUICConn = TLSQUICConn

var clientTLSHook atomic.Pointer[func(*tls.QUICConfig) TLSQUICConn]

// SetClientTLSHook installs, or with nil removes, the client TLS hook.
func SetClientTLSHook(hook func(*tls.QUICConfig) TLSQUICConn) {
	if hook == nil {
		clientTLSHook.Store(nil)
		return
	}
	clientTLSHook.Store(&hook)
}

// newClientTLSConn uses the hook's connection when it supplies one, and
// crypto/tls otherwise.
func newClientTLSConn(config *tls.QUICConfig) TLSQUICConn {
	if hook := clientTLSHook.Load(); hook != nil {
		if conn := (*hook)(config); conn != nil {
			return conn
		}
	}
	return tls.QUICClient(config)
}
'''

PROTOCOL_HOOK = '''// Chimera build-time addition (tools/prepare_quic.py); not upstream quic-go.

package protocol

import (
	"errors"
	"sync/atomic"
)

var initialConnectionIDLength atomic.Int32

// SetInitialConnectionIDLength fixes the length of a client's first
// destination connection ID; 0 restores the random length.
func SetInitialConnectionIDLength(n int) error {
	if n != 0 && (n < MinConnectionIDLenInitial || n > maxConnectionIDLen) {
		return errors.New("initial connection ID length must be 0 or between 8 and 20")
	}
	initialConnectionIDLength.Store(int32(n))
	return nil
}
'''

ROOT_HOOK = '''// Chimera build-time addition (tools/prepare_quic.py); not upstream quic-go.

package quic

import (
	"crypto/tls"

	"github.com/quic-go/quic-go/internal/handshake"
	"github.com/quic-go/quic-go/internal/protocol"
)

// ClientTLSConn is the client side of a connection's TLS handshake.
// *tls.QUICConn satisfies it.
type ClientTLSConn = handshake.TLSQUICConn

// SetClientTLS installs a hook that may supply the client side of the TLS
// handshake for connections dialed after the call. The hook receives the
// configuration quic-go would give tls.QUICClient; when it returns nil,
// crypto/tls is used as usual. nil removes the hook.
func SetClientTLS(hook func(*tls.QUICConfig) ClientTLSConn) {
	handshake.SetClientTLSHook(hook)
}

// SetInitialConnectionIDLength fixes the length (8 to 20) of the destination
// connection ID a client puts in its first Initial packet; 0 restores the
// upstream random length.
func SetInitialConnectionIDLength(n int) error {
	return protocol.SetInitialConnectionIDLength(n)
}
'''


def go(*args):
    return subprocess.check_output(["go", *args], cwd=ROOT, text=True)


def replace_once(s, old, new):
    if s.count(old) != 1:
        raise RuntimeError("Pinned quic-go changed; review bridge anchor: " + old[:100])
    return s.replace(old, new, 1)


def patch(path, update):
    path.parent.chmod(path.parent.stat().st_mode | stat.S_IWRITE)
    path.chmod(path.stat().st_mode | stat.S_IWRITE)
    source = path.read_bytes().decode("utf-8")
    path.write_bytes(update(source).encode("utf-8"))


def add(path, text):
    if path.exists():
        raise RuntimeError("Pinned quic-go already has " + path.name)
    path.parent.chmod(path.parent.stat().st_mode | stat.S_IWRITE)
    path.write_bytes(text.encode("utf-8"))


def patch_tree(dest):
    """Adds the hooks to a copy of the pinned module at dest."""
    crypto_setup = dest / "internal" / "handshake" / "crypto_setup.go"
    connection_id = dest / "internal" / "protocol" / "connection_id.go"
    crypto_stream = dest / "crypto_stream.go"
    patch(crypto_setup, lambda s: replace_once(replace_once(s,
        "\tconn    *tls.QUICConn\n", "\tconn    tlsQUICConn\n"),
        "\tcs.conn = tls.QUICClient(&tls.QUICConfig{", "\tcs.conn = newClientTLSConn(&tls.QUICConfig{"))
    patch(crypto_stream, lambda s: replace_once(s,
        "\t\t\tif a.start == protocol.InvalidByteCount {\n\t\t\t\treturn 1\n\t\t\t}\n"
        "\t\t\tif a.start > b.start {\n\t\t\t\treturn 1\n\t\t\t}\n\t\t\treturn -1\n",
        "\t\t\t// Chimera: unused cuts go last, on either side of the comparison.\n"
        "\t\t\tswitch {\n\t\t\tcase a.start == b.start:\n\t\t\t\treturn 0\n"
        "\t\t\tcase a.start == protocol.InvalidByteCount:\n\t\t\t\treturn 1\n"
        "\t\t\tcase b.start == protocol.InvalidByteCount, a.start < b.start:\n\t\t\t\treturn -1\n"
        "\t\t\t}\n\t\t\treturn 1\n"))
    patch(connection_id, lambda s: replace_once(s,
        "func GenerateConnectionIDForInitial() (ConnectionID, error) {\n",
        "func GenerateConnectionIDForInitial() (ConnectionID, error) {\n"
        "\tif l := int(initialConnectionIDLength.Load()); l != 0 {\n"
        "\t\treturn GenerateConnectionID(l)\n\t}\n"))
    added = [dest / "internal" / "handshake" / "chimera_client_tls.go",
             dest / "internal" / "protocol" / "chimera_connection_id.go",
             dest / "chimera_client_tls.go"]
    for path, text in zip(added, (HANDSHAKE_HOOK, PROTOCOL_HOOK, ROOT_HOOK)):
        add(path, text)
    # Android leads every socket into the VPN unless the app asks for it to stay
    # outside. DialAddr opens its own socket, so it has to offer it first.
    client = dest / "client.go"
    patch(client, lambda s: replace_once(s,
        "func DialAddr(ctx context.Context, addr string, tlsConf *tls.Config, conf *Config) (*Conn, error) {\n"
        "\tudpConn, err := net.ListenUDP(\"udp\", &net.UDPAddr{IP: net.IPv4zero, Port: 0})\n",
        "func DialAddr(ctx context.Context, addr string, tlsConf *tls.Config, conf *Config) (*Conn, error) {\n"
        "\tudpConn, err := net.ListenUDP(\"udp\", &net.UDPAddr{IP: net.IPv4zero, Port: 0})\n"
        "\tif err == nil && ChimeraNewSocket != nil {\n"
        "\t\tif err = ChimeraNewSocket(udpConn); err != nil {\n\t\t\t_ = udpConn.Close()\n\t\t}\n\t}\n")
        + "\n// ChimeraNewSocket sees every socket that DialAddr opens, before it is used.\n"
        "// Set it before the first dial.\nvar ChimeraNewSocket func(*net.UDPConn) error\n")
    subprocess.check_call(["gofmt", "-w", str(client), str(crypto_setup), str(crypto_stream), str(connection_id), *map(str, added)])


def main():
    info = json.loads(go("mod", "download", "-json", MODULE + "@" + VERSION))
    if not info.get("Sum") or info.get("Version") != VERSION:
        raise RuntimeError("Missing authenticated pinned upstream module")
    if go("env", "GOSUMDB").strip() != "sum.golang.org":
        raise RuntimeError("Unexpected checksum database")
    if go("env", "GONOSUMDB").strip() or go("env", "GOPRIVATE").strip():
        raise RuntimeError("Checksum exclusions not permitted")
    go("mod", "verify")
    dest = pathlib.Path(tempfile.mkdtemp(prefix="chimera-quic-")) / "quic-go"
    shutil.copytree(info["Dir"], dest)
    patch_tree(dest)
    subprocess.check_call(["go", "work", "edit", "-replace=" + MODULE + "@" + VERSION + "=" + dest.as_posix()], cwd=ROOT)
    manifest_path = os.environ.get("CHIMERA_QUIC_MANIFEST")
    if manifest_path:
        files = sorted(p for p in dest.rglob("*") if p.is_file())
        with open(manifest_path, "x", encoding="utf-8", newline="\n") as manifest:
            for path in files:
                manifest.write(hashlib.sha256(path.read_bytes()).hexdigest() + "  " + path.relative_to(dest).as_posix() + "\n")
    print("Prepared independently scoped MIT QUIC bridge from", MODULE, VERSION, info["Sum"])


if __name__ == "__main__":
    if len(sys.argv) != 1:
        sys.exit("usage: python3 -B tools/prepare_quic.py")
    main()
