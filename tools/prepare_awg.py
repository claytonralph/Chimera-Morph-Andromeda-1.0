#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build-only MIT backend bridge. Verify upstream first, never edit the module cache."""
import hashlib
import json
import os
import pathlib
import shutil
import stat
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
MODULE = "github.com/amnezia-vpn/amneziawg-go/v3"
VERSION = "v3.1.20261116"

def go(*args):
    return subprocess.check_output(["go", *args], cwd=ROOT, text=True)

def replace_once(s, old, new):
    if s.count(old) != 1:
        raise RuntimeError("Pinned backend changed; review bridge anchor: " + old[:100])
    return s.replace(old, new, 1)

def patch(path, update):
    path.parent.chmod(path.parent.stat().st_mode | stat.S_IWRITE)
    path.chmod(path.stat().st_mode | stat.S_IWRITE)
    source = path.read_bytes().decode("utf-8")
    path.write_bytes(update(source).encode("utf-8"))

info = json.loads(go("mod", "download", "-json", MODULE + "@" + VERSION))
if not info.get("Sum") or info.get("Version") != VERSION:
    raise RuntimeError("Missing authenticated pinned upstream module")
if go("env", "GOSUMDB").strip() != "sum.golang.org":
    raise RuntimeError("Unexpected checksum database")
if go("env", "GONOSUMDB").strip() or go("env", "GOPRIVATE").strip():
    raise RuntimeError("Checksum exclusions not permitted")
go("mod", "verify")
dest = pathlib.Path(tempfile.mkdtemp(prefix="chimera-awg-")) / "backend"
shutil.copytree(info["Dir"], dest)
device = dest / "device" / "device.go"
send = dest / "device" / "send.go"
receive = dest / "device" / "receive.go"
peer = dest / "device" / "peer.go"
timers = dest / "device" / "timers.go"
patch(device, lambda s: replace_once(s, "type Device struct {",
    "type Device struct {\n\tchimeraPadding atomic.Pointer[ChimeraPaddingSelector]\n\tchimeraBeforeSend atomic.Pointer[ChimeraBeforeSend]\n\tchimeraReceive atomic.Pointer[ChimeraReceive]\n\tchimeraEndpoint atomic.Pointer[ChimeraEndpointObserver]\n\tchimeraRetry atomic.Pointer[ChimeraRetryPolicy]\n\tchimeraHandshake atomic.Pointer[ChimeraHandshakeObserver]\n\tchimeraCover atomic.Pointer[ChimeraCoverHooks]") + """
// ChimeraPaddingSelector is an external policy callback. It sees only
// packet sizes and peer identity, never encryption keys or payload bytes.
// Set before bringing the device up. A nil callback preserves upstream behavior.
type ChimeraPaddingSelector func(peer *Peer, inner, framed, overhead, mtu, maximum int) int

func (device *Device) SetChimeraPaddingSelector(selector ChimeraPaddingSelector) {
    device.chimeraPadding.Store(&selector)
}

// ChimeraCoverHooks connect cover traffic. Take is offered every packet from the
// tunnel interface and answers true when it keeps a copy, to be sent later with
// ChimeraSend. Received sees packets that carry nothing; Keepalive may give the content of the next keepalive, so that it can
// be padded like any other packet. Their first byte is zero, which every version
// of this backend treats as a keepalive.
type ChimeraCoverHooks struct {
    Take func(*Peer, []byte) bool
    Received func(*Peer, []byte)
    Keepalive func(*Peer) []byte
}

func (device *Device) SetChimeraCoverHooks(hooks ChimeraCoverHooks) { device.chimeraCover.Store(&hooks) }

// ChimeraCover queues one packet that carries nothing. It never starts a
// handshake and never pushes out waiting packets.
func (peer *Peer) ChimeraCover(content []byte) bool {
    if len(content) == 0 || content[0] != 0 || !peer.isRunning.Load() || !peer.device.isUp() || len(peer.queue.staged) > QueueStagedSize/2 {
        return false
    }
    keypair := peer.keypairs.Current()
    if keypair == nil || keypair.sendNonce.Load() >= RejectAfterMessages || time.Since(keypair.created) >= peer.device.keychainExpireTime() {
        return false
    }
    elem := peer.device.NewOutboundElement()
    elem.isKeepalive = true
    elem.chimeraFill(content)
    container := peer.device.GetOutboundElementsContainer()
    container.elems = append(container.elems, elem)
    peer.StagePackets(container)
    peer.SendStagedPackets()
    return true
}

// ChimeraSend queues packets that Take kept, in order.
func (peer *Peer) ChimeraSend(packets [][]byte) {
    batch := peer.device.BatchSize()
    for len(packets) > 0 && peer.isRunning.Load() {
        n := min(len(packets), batch)
        container := peer.device.GetOutboundElementsContainer()
        for _, packet := range packets[:n] {
            elem := peer.device.NewOutboundElement()
            elem.chimeraFill(packet)
            container.elems = append(container.elems, elem)
        }
        peer.StagePackets(container)
        peer.SendStagedPackets()
        packets = packets[n:]
    }
}

func (elem *QueueOutboundElement) chimeraFill(content []byte) {
    offset := MessageTransportHeaderSize + int(elem.padding)
    elem.packet = elem.buffer[offset : offset+copy(elem.buffer[offset:], content)]
}

// Only immutable packet sizes and actual local send outcomes cross the boundary.
type ChimeraSendSample struct { Inner, Sealed, Extra int; Keepalive bool }
type ChimeraBeforeSend func(*Peer, []ChimeraSendSample) func(error)
type ChimeraReceive func(*Peer, uint64)
func (device *Device) SetChimeraEvidenceCallbacks(send ChimeraBeforeSend, receive ChimeraReceive) {
    device.chimeraBeforeSend.Store(&send)
    device.chimeraReceive.Store(&receive)
}

// Called only at the existing authenticated roaming commit, with the endpoint
// mutex held. The observer must not call back into the device or perform I/O.
type ChimeraEndpointObserver func(*Peer, string, string)
func (device *Device) SetChimeraEndpointObserver(observer ChimeraEndpointObserver) {
    device.chimeraEndpoint.Store(&observer)
}

// These callbacks execute in the existing protocol timer lifecycle.
// They must not re-enter the backend or perform network operations.
type ChimeraRetryPolicy func(*Peer, uint32, uint32) bool
type ChimeraHandshakeObserver func(*Peer)
func (device *Device) SetChimeraTransportCallbacks(retry ChimeraRetryPolicy, handshake ChimeraHandshakeObserver) {
    device.chimeraRetry.Store(&retry)
    device.chimeraHandshake.Store(&handshake)
}
""")
patch(send, lambda s: replace_once(s, "\t\t\t// append trailing zeroes", """
            elem.chimeraInner = len(elem.packet)
            elem.chimeraExtra = 0
            // Chimera policy chooses optional authenticated trailing padding.
            // Never alter keepalives or exceed native buffer / tunnel bounds.
            if selector := device.chimeraPadding.Load(); selector != nil && *selector != nil && len(elem.packet) > 0 {
                overhead := MinMessageSize + int(elem.padding)
                framed := packetSize + paddingSize
                maximum := min(len(elem.buffer), MaxMessageSize)
                if mtu > 0 {
                    maximum = min(maximum, mtu + overhead)
                }
                if framed >= overhead && framed < maximum {
                    extra := (*selector)(elem.peer, len(elem.packet), framed, overhead, mtu, maximum)
                    if extra > 0 && extra <= maximum-framed {
                        paddingSize += extra
                        elem.chimeraExtra = extra
                    }
                }
            }

\t\t\t// append trailing zeroes"""))
def send_evidence(s):
    s = replace_once(s, "type QueueOutboundElement struct {", "type QueueOutboundElement struct {\n\tchimeraInner, chimeraExtra int")
    s = replace_once(s, "\t\terr := peer.SendBuffers(bufs)", """
        var observe func(error)
        if cb := device.chimeraBeforeSend.Load(); dataSent && cb != nil && *cb != nil {
            samples := make([]ChimeraSendSample, 0, len(bufs))
            for _, elem := range elemsContainer.elems {
                if elem.packet != nil {
                    samples = append(samples, ChimeraSendSample{elem.chimeraInner,len(elem.packet),elem.chimeraExtra,elem.isKeepalive})
                }
            }
            observe = (*cb)(peer,samples)
        }
        err := peer.SendBuffers(bufs)""")
    return replace_once(s, '\t\tif err != nil {\n\t\t\tdevice.log.Errorf("%v - Failed to send data packets:', '\t\tif observe != nil { observe(err) }\n\t\tif err != nil {\n\t\t\tdevice.log.Errorf("%v - Failed to send data packets:')
patch(send,send_evidence)
patch(send,lambda s: replace_once(s, "\t\telem.isKeepalive = true\n\t\telemsContainer", '''\t\telem.isKeepalive = true
        if hooks := peer.device.chimeraCover.Load(); hooks != nil && hooks.Keepalive != nil {
            if content := hooks.Keepalive(peer); len(content) > 0 && content[0] == 0 {
                elem.chimeraFill(content)
            }
        }
\t\telemsContainer'''))
patch(send,lambda s: replace_once(s, "\t\t\tif peer == nil {\n\t\t\t\tcontinue\n\t\t\t}\n\t\t\telemsForPeer, ok", '''\t\t\tif peer == nil {
\t\t\t\tcontinue
\t\t\t}
            if hooks := device.chimeraCover.Load(); hooks != nil && hooks.Take != nil && hooks.Take(peer, elem.packet) {
                continue
            }
\t\t\telemsForPeer, ok'''))
patch(receive,lambda s: replace_once(s, "\t\t\tif len(elem.packet) == 0 || elem.packet[0] == 0 {\n", '''\t\t\tif len(elem.packet) == 0 || elem.packet[0] == 0 {
                if hooks := device.chimeraCover.Load(); hooks != nil && hooks.Received != nil && len(elem.packet) > 0 {
                    hooks.Received(peer, elem.packet)
                }
'''))
patch(receive,lambda s: replace_once(s, "\t\tif len(bufs) > 0 {\n\t\t\t_, err := device.tun.device.Write", """
        if cb := device.chimeraReceive.Load(); len(bufs) > 0 && cb != nil && *cb != nil {
            (*cb)(peer,uint64(len(bufs)))
        }
\t\tif len(bufs) > 0 {
\t\t\t_, err := device.tun.device.Write"""))
patch(peer, lambda s: replace_once(s,
    "\tpeer.endpoint.clearSrcOnTx = false\n\tpeer.endpoint.val = endpoint\n}",
    """
    observer := peer.device.chimeraEndpoint.Load()
    previous := ""
    if observer != nil && *observer != nil && peer.endpoint.val != nil {
        previous = peer.endpoint.val.DstToString()
    }
    peer.endpoint.clearSrcOnTx = false
    peer.endpoint.val = endpoint
    if observer != nil && *observer != nil && endpoint != nil {
        (*observer)(peer, previous, endpoint.DstToString())
    }
}"""))
def transport_events(s):
    s = replace_once(s, "\tif peer.timers.handshakeAttempts.Load() > maxAttempts {", """
    attempts := peer.timers.handshakeAttempts.Load()
    exhausted := attempts > maxAttempts
    if cb := peer.device.chimeraRetry.Load(); cb != nil && *cb != nil {
        exhausted = (*cb)(peer, attempts, maxAttempts)
    }
    if exhausted {""")
    return replace_once(s, "\tpeer.lastHandshakeNano.Store(time.Now().UnixNano())", """
    peer.lastHandshakeNano.Store(time.Now().UnixNano())
    if cb := peer.device.chimeraHandshake.Load(); cb != nil && *cb != nil {
        (*cb)(peer)
    }""")
patch(timers,transport_events)
# RC9-DEBUG2: generation-aware receive exit notification and rebind. The
# generation changes BEFORE closing sockets, so expected shutdown and delayed
# notifications cannot reopen an old bind. No upstream cache edits.
def receive_device_lifecycle(s):
    s = replace_once(s, "type Device struct {", "type Device struct {\n\tchimeraRXGeneration atomic.Uint64\n\tchimeraRXCallback atomic.Pointer[ChimeraReceiveStopped]")
    s = replace_once(s, "func closeBindLocked(device *Device) error {", "func closeBindLocked(device *Device) error {\n\tdevice.chimeraRXGeneration.Add(1)")
    s = replace_once(s, "\t// close existing sockets\n", "\treturn device.chimeraBindUpdateLocked()\n}\n\nfunc (device *Device) chimeraBindUpdateLocked() error {\n\t// close existing sockets\n")
    s = replace_once(s, "go device.RoutineReceiveIncoming(batchSize, fn)", "go device.chimeraRoutineReceiveIncoming(batchSize, fn, device.chimeraRXGeneration.Load())")
    return s + """
// ChimeraReceiveStopped identifies an unexpected exit from a specific bind.
// Callback runs outside the receive worker and must tolerate stale events.
type ChimeraReceiveStopped func(uint64, string, error)
func (device *Device) SetChimeraReceiveStoppedCallback(fn ChimeraReceiveStopped) {
    if fn == nil { device.chimeraRXCallback.Store(nil); return }
    device.chimeraRXCallback.Store(&fn)
}
func (device *Device) ChimeraReceiveGeneration() uint64 { return device.chimeraRXGeneration.Load() }
func (device *Device) chimeraReceiveStopped(generation uint64, receiver string, err error) {
    if !device.isUp() || device.chimeraRXGeneration.Load() != generation { return }
    device.log.Errorf("Routine: receive incoming %s stopped unexpectedly: %v", receiver, err)
    if fn := device.chimeraRXCallback.Load(); fn != nil { go (*fn)(generation, receiver, err) }
}
// Check generation under the same locks as socket lifecycle. Never bring a
// down/closed device up; preserve the existing bind type and policy.
func (device *Device) ChimeraRecoverReceive(generation uint64) (uint64, bool, error) {
    device.state.Lock()
    defer device.state.Unlock()
    device.net.Lock()
    defer device.net.Unlock()
    if !device.isUp() || generation != device.chimeraRXGeneration.Load() {
        return device.chimeraRXGeneration.Load(), false, nil
    }
    // Upstream BindUpdate clears net.port on a failed open. Recovery
    // must retry the same port, not silently switch to an ephemeral port.
    port := device.net.port
    err := device.chimeraBindUpdateLocked()
    if err != nil { device.net.port = port }
    return device.chimeraRXGeneration.Load(), true, err
}
"""
patch(device, receive_device_lifecycle)
# Chimera moves a session to another path as soon as one is ready. Upstream
# repeats a handshake at most every five seconds, so a new path would wait.
patch(send, lambda s: replace_once(s, "func (peer *Peer) SendHandshakeInitiation(isRetry bool) error {", '''// ChimeraHandshakeNow sends a handshake at once, whenever the last one was.
func (peer *Peer) ChimeraHandshakeNow() error {
	peer.handshake.mutex.Lock()
	peer.handshake.lastSentHandshake = time.Time{}
	peer.handshake.mutex.Unlock()
	return peer.SendHandshakeInitiation(false)
}

func (peer *Peer) SendHandshakeInitiation(isRetry bool) error {'''))
def receive_worker_lifecycle(s):
    s = replace_once(s, "\trecvName := recv.PrettyName()", "\tdevice.chimeraRoutineReceiveIncoming(maxBatchSize, recv, device.chimeraRXGeneration.Load())\n}\n\nfunc (device *Device) chimeraRoutineReceiveIncoming(maxBatchSize int, recv conn.ReceiveFunc, generation uint64) {\n\trecvName := recv.PrettyName()")
    s = replace_once(s, "if errors.Is(err, net.ErrClosed) {\n\t\t\t\treturn", "if errors.Is(err, net.ErrClosed) {\n\t\t\t\tdevice.chimeraReceiveStopped(generation, recvName, err)\n\t\t\t\treturn")
    s = replace_once(s, "if neterr, ok := err.(net.Error); ok && !neterr.Temporary() {\n\t\t\t\treturn", "if neterr, ok := err.(net.Error); ok && !neterr.Temporary() {\n\t\t\t\tdevice.chimeraReceiveStopped(generation, recvName, err)\n\t\t\t\treturn")
    return replace_once(s, "\t\t\treturn\n\t\t}\n\t\tdeathSpiral = 0", "\t\t\tdevice.chimeraReceiveStopped(generation, recvName, err)\n\t\t\treturn\n\t\t}\n\t\tdeathSpiral = 0")
patch(receive, receive_worker_lifecycle)
# RC10.12: upstream StdNetBind.Open assigns the IPv6 listen result to `port`
# before deciding to ignore EAFNOSUPPORT. On a kernel without IPv6 (for example
# ipv6.disable=1) Open therefore reports port 0 although the IPv4 socket is
# bound, and Chimera's TLS generation readback correctly refuses that state.
# Keep the IPv4 port unless the IPv6 listen actually succeeds.
bind_std = dest / "conn" / "bind_std.go"
patch(bind_std, lambda s: replace_once(s,
    "\t// Listen on the same port as we're using for ipv4.\n\tv6conn, port, err = listenNet(\"udp6\", port)\n",
    "\t// Listen on the same port as we're using for ipv4.\n\tvar v6port int\n\tv6conn, v6port, err = listenNet(\"udp6\", port)\n\tif err == nil {\n\t\tport = v6port\n\t}\n"))
# R20: with UDP receive offload (GRO, on by default on current Linux) the
# bind reads a batch and splits it, but upstream copies only each datagram's
# bytes and sender, not its control data. That control data carries the
# address the datagram was sent to (IP_PKTINFO), which sticky sockets use as
# the reply's source. Without it a server with several addresses answers from
# whichever one the kernel picks: a device that reached it on a spare address
# is pulled back to the blocked one, and under a full tunnel the device's
# outer packets loop into its own tunnel. Keep the control data on each split.
patch(bind_std, lambda s: replace_once(s,
    "\t\t\tmsgs[n].N = copied\n\t\t\tmsgs[n].Addr = msg.Addr\n",
    "\t\t\tmsgs[n].N = copied\n\t\t\tmsgs[n].Addr = msg.Addr\n"
    "\t\t\t// Chimera: keep the control data (the address the datagram was sent to)\n"
    "\t\t\t// so the reply leaves from that address. n never exceeds i, and when\n"
    "\t\t\t// n == i this copies the slice onto itself.\n"
    "\t\t\tmsgs[n].OOB = append(msgs[n].OOB[:0], msg.OOB[:msg.NN]...)\n"
    "\t\t\tmsgs[n].NN = len(msgs[n].OOB)\n"))
# R24 native Windows qualification: an ICMP port-unreachable response to
# an earlier unconnected UDP send is reported as WSAECONNRESET by Winsock
# RIO. It is not a permanent receive failure. The completed receive was
# already requeued, so retry this one status as with oversized datagrams.
# Go's standard UDP implementation suppresses this notification at socket
# setup; RIO needs the equivalent handling here. Retain all other errors,
# shutdown checks, authenticated packet processing and receive recovery.
bind_windows = dest / "conn" / "bind_windows.go"
# A network on the way can have a smaller packet limit than this computer's. The
# system then refuses batches of larger packets for good; sent one by one, it
# divides them.
patch(bind_std, lambda s: replace_once(s,
    "\t\tif err != nil && offload && errShouldDisableUDPGSO(err) {\n",
    "\t\tif errors.Is(err, syscall.EMSGSIZE) {\n\t\t\toffload = false\n\t\t\tgoto retry\n\t\t}\n"
    "\t\tif err != nil && offload && errShouldDisableUDPGSO(err) {\n"))
patch(bind_windows, lambda s: replace_once(s,
    "if windows.Errno(results[0].Status) == windows.WSAEMSGSIZE {",
    "if status := windows.Errno(results[0].Status); status == windows.WSAEMSGSIZE || status == windows.WSAECONNRESET {"))
# Android leads every socket into the VPN unless the app asks for it to stay
# outside; the app does that for each socket the bind opens.
controlfns = dest / "conn" / "controlfns.go"
patch(controlfns, lambda s: replace_once(s, "var controlFns = []controlFn{}\n", """var controlFns = []controlFn{}

// ChimeraSocketControl adds a function that runs on every socket the bind
// opens, before it is bound. Call it before the first bind.
func ChimeraSocketControl(fn func(network, address string, c syscall.RawConn) error) {
	controlFns = append(controlFns, fn)
}
"""))
subprocess.check_call(["gofmt", "-w", str(controlfns), str(device), str(send), str(receive), str(peer), str(timers), str(bind_std), str(bind_windows)])
subprocess.check_call(["go", "work", "edit", "-replace=" + MODULE + "@" + VERSION + "=" + dest.as_posix()], cwd=ROOT)
manifest_path = os.environ.get("CHIMERA_BACKEND_MANIFEST")
if manifest_path:
    files = sorted(p for p in dest.rglob("*") if p.is_file())
    with open(manifest_path, "x", encoding="utf-8", newline="\n") as manifest:
        for path in files:
            manifest.write(hashlib.sha256(path.read_bytes()).hexdigest() + "  " + path.relative_to(dest).as_posix() + "\n")
print("Prepared independently scoped MIT backend bridge from", MODULE, VERSION, info["Sum"])
