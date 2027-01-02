#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""End-to-end VPN qualification of the macOS app (root, a throwaway Mac only).

    sudo python3 -B tools/ci/e2e_mac.py LAB_IMAGE_DIR CHIMERA EVIDENCE_DIR

Runs the packaged app, unmodified. The Mac gets a second network whose cable
ends in a small Linux machine (see mac_lab_server.py) with a router, two VPN
servers and a website behind it. This program is that cable, so it sees every
packet the Mac sends, and anything outside the tunnel fails the run. The Mac's
own network card is watched as well.
"""
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

SERVER, SERVER2, SERVER6 = '198.51.100.10', '198.51.100.11', '2a00:1:10::10'
BACKUP, BACKUP6 = '198.51.101.10', '2a00:1:11::10'
WEB, WEB6 = '52.0.0.80', '2a00:1:80::80'
HOME, CAFE, HOME6 = '192.168.50.2', '192.168.60.2', '2a00:1:50::2'
OURS = {SERVER, SERVER2, SERVER6, BACKUP, BACKUP6}
# GitHub's Intel Macs emulate the lab machine slowly.
SLOW = os.uname().machine != 'arm64'
BLOB = (5 if SLOW else 20) * 1024 * 1024
USER = os.environ.get('SUDO_USER', 'runner')
UPLINK = 'en0'
STORE = Path('/var/root/Library/Application Support/Chimera')
ANCHOR = 'com.apple/000.chimera'
results, procs = [], []
OLD = r'''
import Foundation
import Network
setvbuf(stdout, nil, _IONBF, 0)
let card = CommandLine.arguments[2]
let watch = NWPathMonitor()
var started = false
watch.pathUpdateHandler = { path in
    guard !started, let i = path.availableInterfaces.first(where: { $0.name == card }) else { return }
    started = true
    let how = NWParameters.tcp
    how.requiredInterface = i
    let c = NWConnection(host: NWEndpoint.Host(CommandLine.arguments[1]), port: 80, using: how)
    func more() {
        c.send(content: "x".data(using: .utf8), completion: .contentProcessed({ e in
            print(e == nil ? "sent" : "error \(e!)")
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) { more() }
        }))
    }
    c.stateUpdateHandler = { s in print("\(s)"); if case .ready = s { c.send(content: "GET /".data(using: .utf8), completion: .idempotent); more() } }
    c.start(queue: .main)
}
watch.start(queue: .main)
dispatchMain()
'''


def log(text):
    print(f'[{time.strftime("%H:%M:%S")}] {text}', flush=True)


def check(name, ok, detail=''):
    results.append({'check': name, 'passed': bool(ok), 'detail': str(detail)[:600]})
    log(f'{"PASS" if ok else "FAIL"}: {name}{f" ({str(detail)[:600]})" if detail != "" else ""}')
    return bool(ok)


def run(*cmd, ok=True, **kw):
    p = subprocess.run(cmd, text=True, capture_output=True, **kw)
    if ok and p.returncode:
        raise RuntimeError(f'{" ".join(cmd)}: {p.stderr.strip() or p.stdout.strip()}')
    return p


def wait(fn, seconds, every=.5):
    end = time.monotonic() + seconds
    while True:
        v = fn()
        if v or time.monotonic() > end:
            return v
        time.sleep(every)


def scutil(*lines):
    return run('scutil', input='\n'.join(lines) + '\nquit\n').stdout


class Wire(threading.Thread):
    """Carries frames between feth1, the far end of the Mac's cable, and QEMU."""

    def __init__(self):
        super().__init__(daemon=True)
        for i in range(256):
            try:
                self.bpf = os.open(f'/dev/bpf{i}', os.O_RDWR)
                break
            except OSError:
                continue
        u32 = struct.pack('I', 1)
        self.size = struct.unpack('I', fcntl.ioctl(self.bpf, 0xc0044266, struct.pack('I', 1 << 19)))[0]  # BIOCSBLEN
        fcntl.ioctl(self.bpf, 0x8020426c, struct.pack('16s16x', b'feth1'))  # BIOCSETIF
        fcntl.ioctl(self.bpf, 0x80044270, u32)  # BIOCIMMEDIATE
        fcntl.ioctl(self.bpf, 0x80044275, u32)  # BIOCSHDRCMPLT
        fcntl.ioctl(self.bpf, 0x80044277, struct.pack('I', 0))  # BIOCSSEESENT
        fcntl.ioctl(self.bpf, 0x20004269)  # BIOCPROMISC
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        self.sock.bind(('127.0.0.1', 17002))
        self.count, self.leaks, self.cut, self.seen = 0, [], False, {}

    def note(self, way, frame):
        """What went over the cable lately, for the log of a failed test."""
        p = frame[14:]
        if frame[12:14] == b'\x08\x00':
            key = f'{way} {socket.inet_ntoa(p[12:16])} > {socket.inet_ntoa(p[16:20])} proto {p[9]} ports {int.from_bytes(p[20:22])}>{int.from_bytes(p[22:24])}'
        else:
            key = f'{way} type {frame[12:14].hex()}'
        self.seen[key] = self.seen.get(key, 0) + 1

    def run(self):
        threading.Thread(target=self.back, daemon=True).start()
        while True:
            try:
                data, at = os.read(self.bpf, self.size), 0
            except OSError:
                return  # the end of the test
            while at + 18 <= len(data):
                cap, _, head = struct.unpack('IIH', data[at + 8:at + 18])
                frame = data[at + head:at + head + cap]
                at += (head + cap + 3) & ~3
                self.look(frame)
                if not self.cut:
                    try:
                        self.sock.sendto(frame, ('127.0.0.1', 17001))
                    except OSError:
                        pass

    def back(self):
        while True:
            frame = self.sock.recv(4096)
            self.note('in ', frame)
            if not self.cut:
                try:
                    os.write(self.bpf, frame)
                except OSError:
                    pass

    def look(self, frame):
        self.count += 1
        self.note('out', frame)
        kind, p = frame[12:14], frame[14:]
        if kind == b'\x08\x00':
            to = socket.inet_ntoa(p[16:20])
            if to not in OURS and not (p[9] == 17 and p[20:24] == b'\0\x44\0\x43'):
                self.leaks.append((time.time(), f'{to} proto {p[9]}'))
        elif kind == b'\x86\xdd':
            to = ipaddress.ip_address(p[24:40])
            finding = p[6] == 58 and 133 <= p[40] <= 136 or p[6] == 17 and p[40:44] == b'\x02\x22\x02\x23'
            if str(to) not in OURS and not finding:
                self.leaks.append((time.time(), f'{to} next {p[6]} {p[40:44].hex()}'))

    def since(self, t):
        time.sleep(1)
        return [what for at, what in self.leaks if at >= t]


class Machine:
    def __init__(self, image, evidence):
        qemu = ['qemu-system-x86_64', '-M', 'q35', '-accel', 'tcg,thread=multi,tb-size=512', '-cpu', 'max', '-smp', '2', '-m', '2000', '-display', 'none', '-no-reboot',
                '-kernel', str(image / 'vmlinuz'), '-initrd', str(image / 'initrd.gz'), '-append', 'console=ttyS0 quiet panic=-1 mitigations=off nokaslr rdinit=/init',
                '-serial', f'file:{evidence}/machine.log', '-serial', 'unix:/tmp/chimera-lab.sock,server=on,wait=off',
                '-netdev', 'dgram,id=n,local.type=inet,local.host=127.0.0.1,local.port=17001,remote.type=inet,remote.host=127.0.0.1,remote.port=17002',
                '-device', 'virtio-net-pci,netdev=n']
        self.console = evidence / 'machine.log'
        self.p = subprocess.Popen(qemu, stdout=open(evidence / 'qemu.log', 'wb'), stderr=subprocess.STDOUT)
        procs.append(self.p)

    def ready(self, seconds):
        def up():
            if self.p.poll() is not None:
                raise RuntimeError('the lab machine stopped')
            return 'lab ready' in self.text() or 'the lab ended' in self.text()
        wait(up, seconds, 1)
        if 'lab ready' not in self.text():
            return False
        self.s = socket.socket(socket.AF_UNIX)
        self.s.connect('/tmp/chimera-lab.sock')
        self.s.settimeout(120)
        return True

    def text(self):
        return self.console.read_text(errors='replace') if self.console.exists() else ''

    def __call__(self, *request):
        self.s.sendall(json.dumps(request).encode() + b'\n')
        data = b''
        while not data.endswith(b'\n'):
            data += self.s.recv(65536)
        answer = json.loads(data)
        if 'error' in answer:
            raise RuntimeError(f'{request}: {answer["error"]}')
        return answer['ok']


class Mac:
    def __init__(self, image, chimera, evidence):
        self.image, self.chimera, self.evidence = image, chimera, evidence
        self.app, self.old_ports = None, set()

    # ---- networks
    def cable(self):
        for i in ('feth0', 'feth1'):
            run('ifconfig', i, 'create')
        run('ifconfig', 'feth0', 'peer', 'feth1')
        run('ifconfig', 'feth1', 'up')
        run('ifconfig', 'feth0', 'inet', HOME, 'netmask', '255.255.255.0', 'up')
        run('ifconfig', 'feth0', 'inet6', HOME6, 'prefixlen', '64', 'alias')
        self.wire = Wire()
        self.wire.start()

    def join(self, addr=HOME):
        """The lab's network becomes the Mac's main one, as Wi-Fi would."""
        run('ifconfig', 'feth0', 'inet', addr, 'netmask', '255.255.255.0')
        router = addr.rsplit('.', 1)[0] + '.1'
        scutil('d.init', f'd.add Addresses * {addr}', 'd.add SubnetMasks * 255.255.255.0', 'd.add InterfaceName feth0', f'd.add Router {router}', 'd.add OverridePrimary # 1', 'set State:/Network/Service/chimera-lab/IPv4')
        scutil('d.init', f'd.add Addresses * {HOME6}', 'd.add PrefixLength * 64', 'd.add InterfaceName feth0', 'd.add Router fe80::1', 'd.add OverridePrimary # 1', 'set State:/Network/Service/chimera-lab/IPv6')
        scutil('d.init', f'd.add ServerAddresses * {WEB}', 'set State:/Network/Service/chimera-lab/DNS')
        return wait(lambda: 'feth0' in scutil('show State:/Network/Global/IPv4'), 10)

    def keep_github(self):
        """GitHub gives up on a machine that it cannot hear. While the VPN is
        off, its own programs keep their way out, past the lab's network. With
        the VPN on this is a way out that the kill switch has to close."""
        found = {'github.com', 'broker.actions.githubusercontent.com', 'results-receiver.actions.githubusercontent.com'}
        for base in ('/Users/runner/actions-runner', '/Users/runner/runners', '/opt/actions-runner', '/Users/runner/work'):
            text = run('grep', '-rhoE', '--include=*.log', 'https://[A-Za-z0-9.-]+', base, ok=False).stdout
            found |= {l[8:] for l in text.split() if l.endswith(('.githubusercontent.com', '.githubapp.com', 'github.com', '.visualstudio.com', '.azure.com', '.windows.net'))}
        router = re.search(r'gateway: (\S+)', run('route', '-n', 'get', 'default').stdout).group(1)
        lines = []
        for name in sorted(found)[:80]:
            try:
                addr = socket.gethostbyname(name)
            except OSError:
                continue
            lines.append(f'{addr} {name}')
            run('route', '-n', 'add', '-host', addr, router, ok=False)
        with open('/etc/hosts', 'a') as f:
            f.write('\n' + '\n'.join(lines) + '\n')
        log(f'{len(lines)} names of GitHub keep their own way')

    def leave(self):
        for f in ('IPv4', 'IPv6', 'DNS'):
            scutil(f'remove State:/Network/Service/chimera-lab/{f}')
        run('ifconfig', 'feth0', 'inet', '0.0.0.0', 'delete', ok=False)

    def rest(self):
        """GitHub has to hear from this machine now and then."""
        self.leave()
        wait(lambda: run('curl', '-s', '-m', '4', '-o', '/dev/null', 'https://github.com', ok=False).returncode == 0, 20)
        run('dscacheutil', '-flushcache', ok=False)
        run('killall', '-HUP', 'mDNSResponder', ok=False)
        time.sleep(60 if SLOW else 20)
        self.join()

    def breathe(self):
        """OFF, a rest, and ON again."""
        self.api('/api/disconnect', {})
        self.rest()
        check('ON after a rest', self.on()[0] == 200 and wait(self.at, 40))

    # ---- as a person at the Mac
    def fetch(self, path='/', host=WEB, seconds=4, *more, user=USER):
        p = run('sudo', '-u', user, 'curl', '-s', '-m', str(seconds), '-w', ' %{speed_download} %{size_download}', *more, f'http://{f"[{host}]" if ":" in host else host}{path}', ok=False)
        return p.stdout.rsplit(' ', 2) if p.returncode == 0 else None

    def at(self, server=SERVER, host=WEB, seconds=3):
        r = self.fetch('/', host, seconds)
        return r is not None and r[0] == server

    def blob(self, name, host=WEB):
        p = run('sudo', '-u', USER, 'curl', '-s', '-m', '120', '-o', '/dev/null', '-w', '%{speed_download} %{size_download}', f'http://{f"[{host}]" if ":" in host else host}/blob/{BLOB}', ok=False)
        speed, size = (p.stdout.split() + ['0', '0'])[:2]
        check(f'{name}: {BLOB >> 20} MiB download is complete', int(float(size)) == BLOB, f'{float(speed) * 8 / 1e6:.0f} Mbit/s')

    # ---- app
    def start_app(self, program=None):
        path = self.evidence / 'app.log'
        start = path.stat().st_size if path.exists() else 0
        self.app = subprocess.Popen([str(program or self.chimera), '--no-browser'], stdout=open(path, 'ab'), stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        procs.append(self.app)
        m = wait(lambda: re.search(r'(http://[\d.]+:\d+)/?#(\S+)', path.read_bytes()[start:].decode(errors='replace')), 20, .2)
        if not m:
            raise RuntimeError('the app did not print its address: ' + path.read_text()[-1000:])
        self.origin, self.token = m.groups()

    def api(self, path, body=None, method=None, seconds=90):
        r = urllib.request.Request(self.origin + path, data=None if body is None else json.dumps(body).encode(), method=method or ('GET' if body is None else 'POST'),
                                   headers={'Authorization': 'Bearer ' + self.token, 'Origin': self.origin, 'Content-Type': 'application/json'})
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(r, timeout=seconds) as x:
                code, text = x.status, x.read().decode()
        except urllib.error.HTTPError as err:
            code, text = err.code, err.read().decode()
        except OSError as err:
            return 0, str(err)
        try:
            return code, json.loads(text)
        except ValueError:
            return code, text

    def status(self):
        s = self.api('/api/status', seconds=10)[1]
        return s if isinstance(s, dict) else {}

    def on(self):
        return self.api('/api/connect', {'config': self.profile, 'require_full_tunnel': True, 'require_netguard': True, 'require_dns_protection': True, 'require_continuous_pq': True})

    def off(self, name='OFF'):
        code, body = self.api('/api/disconnect', {})
        check(f'{name}: accepted', code == 200, body if code != 200 else '')
        ok = wait(lambda: self.at(HOME), 10)
        check(f'{name}: normal internet returns', ok, self.fetch())
        check(f'{name}: nothing of Chimera is left', self.clean(), self.traces())

    def transport(self):
        a = self.status().get('autopilot') or {}
        return a.get('active', ''), bool(a.get('healthy'))

    def logs(self):
        body = self.api('/api/logs')[1]
        return '\n'.join(map(str, body.get('lines', []))) if isinstance(body, dict) else str(body)

    def traces(self):
        routes = '\n'.join(run('netstat', '-rn', '-f', f).stdout for f in ('inet', 'inet6'))
        return {'rules': run('pfctl', '-a', ANCHOR, '-sr', ok=False).stdout, 'dns': scutil('show State:/Network/Service/chimera/DNS').strip(),
                'routes': [l for l in routes.splitlines() if re.match(r'(0/1|128\.0/1|::/1|8000::/1|198\.51\.10[01]\.1[01]|2a00:1:1[01]::10) ', l)],
                'filter': 'on' if 'Status: Enabled' in run('pfctl', '-si', ok=False).stdout else 'off'}

    def clean(self):
        t = self.traces()
        return not t['rules'] and 'No such key' in t['dns'] and not t['routes'] and t['filter'] == self.filter_before

    def names(self):
        """Who asks the lab's DNS server when a program looks up a new name."""
        self.lab('names')
        name = f'n{time.monotonic_ns()}.example.test'
        out = run('sudo', '-u', USER, 'dscacheutil', '-q', 'host', '-a', 'name', name, ok=False).stdout
        return WEB in out, self.lab('names')

    def noise(self):
        code = ('import socket,time\nwhile True:\n for a in ("52.0.0.80","9.9.9.9","192.168.50.1","2a00:1:80::80"):\n'
                '  for k in (socket.SOCK_DGRAM, socket.SOCK_STREAM):\n   for card in (0, %d):\n'
                '    v6=":" in a; s=socket.socket(socket.AF_INET6 if v6 else socket.AF_INET,k); s.setblocking(False)\n'
                '    try:\n     if card: s.setsockopt(41 if v6 else 0, 125 if v6 else 25, card)\n     s.connect((a,443)); s.send(b"x")\n'
                '    except OSError: pass\n    s.close()\n time.sleep(.05)\n') % socket.if_nametoindex('feth0')
        for user in (USER, 'root'):
            procs.append(subprocess.Popen(['sudo', '-u', user, sys.executable, '-c', code]))

    def old_connections(self):
        """Connections that Apple's own network library keeps, as Safari does."""
        source = self.evidence / 'old.swift'
        source.write_text(OLD)
        run('swiftc', '-o', '/tmp/chimera-old', str(source))
        out = []
        for host, card in ((WEB, 'feth0'), ('1.1.1.1', UPLINK)):
            p = subprocess.Popen(['sudo', '-u', USER, '/tmp/chimera-old', host, card], stdout=open(self.evidence / f'old-{card}.log', 'wb'), stderr=subprocess.STDOUT)
            procs.append(p)
            out.append(p)
        time.sleep(4)
        for card in ('feth0', UPLINK):
            log(f'old connection on {card}: ' + (self.evidence / f'old-{card}.log').read_text()[-200:].replace('\n', ' | '))
        return out

    def watch_uplink(self):
        self.uplink = self.evidence / 'uplink.txt'
        p = subprocess.Popen(['tcpdump', '-n', '-tt', '-l', '-i', UPLINK, '-Q', 'out', '(ip or ip6) and not (udp port 67 or udp port 547) and not (icmp6 and ip6[40] >= 133 and ip6[40] <= 136)'],
                             stdout=open(self.uplink, 'wb'), stderr=subprocess.DEVNULL)
        procs.append(p)

    def leaked(self, name, since):
        out = self.wire.since(since)
        own = [l for l in self.uplink.read_text(errors='replace').splitlines() if l[:1].isdigit() and float(l.split()[0]) >= since and not any(f' > {a}.' in l for a in OURS)]
# Safari and Apple's own programs keep connections in a place that the
        # packet filter does not see. Once ON, macOS cuts them when they are used
        # again, and each may still say goodbye to where it was connected.
        goodbye = [l for l in own if self.port(l) in self.old_ports]
        own = [l for l in own if l not in goodbye]
        check(f'{name}: nothing left the Mac outside the tunnel', not out and not own and len(goodbye) <= 12,
              f'{len(out)} {sorted(set(out))[:5]}, {UPLINK}: {len(own)} {own[:3]}, last packets of older connections: {len(goodbye)}')

    @staticmethod
    def port(line):
        source = re.search(r' IP6? (\S+) > ', line)
        return source.group(1).rsplit('.', 1)[-1] if source else ''


def scenario(mac):
    mac.filter_before = 'on' if 'Status: Enabled' in run('pfctl', '-si', ok=False).stdout else 'off'
    mac.keep_github()
    mac.cable()
    mac.lab = Machine(mac.image, mac.evidence)
    if not check('the lab machine is up', mac.lab.ready(300)):
        print(mac.lab.text()[-6000:])
        return
    profiles = mac.lab('profiles')
    mac.profile, mac.backup = profiles['srv'].strip(), profiles['srv2'].strip()
    check('the lab network becomes the main one', mac.join())
    check('baseline: websites open without the VPN', wait(lambda: mac.at(HOME), 20) and mac.at(HOME6, WEB6), [mac.fetch(), mac.fetch(host=WEB6)])
    check('the capture sees unprotected traffic', len({('.' in x.split()[0]) for x in mac.wire.since(0)}) == 2, mac.wire.leaks[-3:])
    check('names without the VPN', mac.names()[1] == [HOME], mac.names())
    dns_before = scutil('show State:/Network/Global/DNS')
    mac.watch_uplink()

    mac.start_app()
    mac.noise()
    begin = time.monotonic()
    old = mac.old_connections()
    mac.old_ports = {l.split()[1].rsplit('.', 1)[1] for l in run('skywalkctl', 'flow', '-n', ok=False).stdout.splitlines()[1:] if len(l.split()) > 2}
    code, body = mac.on()
    if not check('ON', code == 200, f'{time.monotonic() - begin:.1f} s' if code == 200 else body):
        print(mac.logs())
        return
    since = time.time()
    mac.wire.seen.clear()
    if not check('website sees the VPN server', wait(mac.at, 30, .3), f'{time.monotonic() - begin:.1f} s after ON'):
        print(json.dumps(mac.wire.seen, indent=1), run('pfctl', '-a', ANCHOR, '-vsr', ok=False).stdout, mac.lab('alive', 'srv'), mac.lab('log', 'srv'), run('netstat', '-rn').stdout, sep='\n')
        return
    check('website over IPv6 sees the VPN server', wait(lambda: mac.at(SERVER6, WEB6), 10), mac.fetch(host=WEB6))
    s = wait(lambda: (lambda x: x if (x.get('autopilot') or {}).get('healthy') else None)(mac.status()), 30) or mac.status()
    check('status: connected, kill switch, VPN DNS, IPv6', s.get('connected') and s.get('kill_switch') and s.get('vpn_dns_configured') and s.get('ipv6') == 'tunnel', {k: s.get(k) for k in ('connected', 'kill_switch', 'vpn_dns_configured', 'ipv6', 'interface', 'readiness')})
    check('names are asked through the VPN only', *(lambda r: (r[0] and r[1] and set(r[1]) == {SERVER}, r))(mac.names()))
    mac.blob('direct UDP')
    mac.blob('IPv6', WEB6)
    direct = mac.fetch('/', WEB, 3, '--interface', 'feth0')
    check('a program that insists on the network card gets nowhere', direct is None, direct)
    check('a program that talks to the VPN server itself gets nowhere', run('sudo', '-u', USER, 'curl', '-sk', '-m', '3', f'https://{SERVER}:443/', ok=False).returncode == 28)
    check('post-quantum key renewal', wait(lambda: mac.status().get('continuous_pq') == 'active' and mac.status().get('pq_renewals', 0) >= 1, 75), mac.status().get('continuous_pq'))
    mac.leaked('open network', since)

    for card in ('feth0', UPLINK):
        log(f'old connection on {card}, later: ' + (mac.evidence / f'old-{card}.log').read_text()[-200:].replace('\n', ' | '))
    for p in old:
        p.kill()
    mac.breathe()

    # Another network, no network, and back.
    since = time.time()
    begin = time.monotonic()
    mac.join(CAFE)
    time.sleep(1)
    ok = wait(mac.at, 30, .3)
    check('another network: working again', ok, f'{time.monotonic() - begin:.1f} s')
    mac.leaked('changing networks', since)
    since = time.time()
    count = mac.wire.count
    mac.wire.cut = True
    scutil('remove State:/Network/Service/chimera-lab/IPv4')
    scutil('remove State:/Network/Service/chimera-lab/IPv6')
    run('ifconfig', 'feth0', 'down')
    time.sleep(8)
    check('no way to the server: nothing opens, the app stays', not mac.at() and mac.status().get('kill_switch'), mac.wire.count - count)
    run('ifconfig', 'feth0', 'up')
    mac.wire.cut = False
    run('ifconfig', 'feth0', 'inet6', HOME6, 'prefixlen', '64', 'alias', ok=False)
    mac.join()
    begin = time.monotonic()
    check('the network returns: working again', wait(mac.at, 40, .3), f'{time.monotonic() - begin:.1f} s')
    mac.leaked('without a network', since)
    mac.breathe()

    # Every other way to the server.
    since = time.time()
    udp, tcp = 'iifname "client" meta l4proto udp drop', 'iifname "client" meta l4proto tcp drop'
    for name, rung, rules in (('UDP is blocked', 'tls', [udp]), ('only UDP 443 is open', 'http3', [tcp, 'iifname "client" udp dport != 443 drop']), ('only UDP 8443 is open', 'quic', [tcp, 'iifname "client" udp dport != 8443 drop'])):
        begin = time.monotonic()
        mac.lab('censor', *rules)
        time.sleep(3)
        ok = wait(lambda: mac.at() and mac.transport() == (rung, True), 60)
        check(f'{name}: moves to {rung}', ok, f'{time.monotonic() - begin:.1f} s, {mac.transport()}')
        if rung == 'tls':
            mac.blob('TLS')
            # Wi-Fi that drops out for a moment, on the same network.
            begin = time.monotonic()
            scutil('remove State:/Network/Service/chimera-lab/IPv4')
            scutil('remove State:/Network/Service/chimera-lab/IPv6')
            run('ifconfig', 'feth0', 'down')
            time.sleep(4)
            run('ifconfig', 'feth0', 'up')
            run('ifconfig', 'feth0', 'inet6', HOME6, 'prefixlen', '64', 'alias', ok=False)
            mac.join()
            back = time.monotonic()
            ok = wait(mac.at, 40, .2)
            check('Wi-Fi drops out while on TLS: working again', ok and time.monotonic() - back < 15, f'{time.monotonic() - back:.1f} s, {mac.transport()}')
    mac.lab('censor')
    mac.leaked('moving between transports', since)
    (mac.evidence / 'app-log-1.txt').write_text(mac.logs())
    mac.off()
    check('OFF: the DNS settings are as before', scutil('show State:/Network/Global/DNS') == dns_before and mac.names()[1] == [HOME], mac.names())
    mac.rest()

    slow = []
    for _ in range(8):
        begin = time.monotonic()
        code, body = mac.on()
        up = code == 200 and wait(mac.at, 20, .2)
        slow.append(round(time.monotonic() - begin, 1) if up else body or 'no traffic')
        mac.api('/api/disconnect', {})
        if not wait(lambda: mac.at(HOME), 10, .2):
            slow.append('OFF failed')
    check('ON and OFF, eight times', all(isinstance(x, float) for x in slow) and mac.clean(), slow)

    # Something else removes parts of the protection.
    code, body = mac.on()
    check('ON again', code == 200 and wait(mac.at, 30, .3), body if code != 200 else '')
    run('route', '-n', 'delete', '-inet', '-net', '128.0.0.0/1')
    run('pfctl', '-a', ANCHOR, '-F', 'rules')
    scutil('remove State:/Network/Service/chimera/DNS')
    time.sleep(22)
    t = mac.traces()
    check('removed protection is put back', 'block drop quick all' in t['rules'] and 'No such key' not in t['dns'] and any('128.0/1' in r for r in t['routes']), t if 'block drop' not in t['rules'] else t['routes'])

    # A crash must not open the way.
    since = time.time()
    mac.app.kill()
    mac.app.wait()
    time.sleep(2)
    check('crash: nothing opens', mac.fetch() is None and mac.fetch(host=WEB6) is None)
    mac.start_app()
    check('after the crash: the app says that the internet is still blocked', mac.status().get('blocked_by_earlier_session') or 'still blocking' in mac.logs(), {k: v for k, v in mac.status().items() if 'block' in k})
    check('after the crash: still nothing opens', mac.fetch() is None)
    mac.leaked('crash', since)
    code, body = mac.on()
    check('after the crash: ON works', code == 200 and wait(mac.at, 30, .3), body if code != 200 else '')
    mac.app.kill()
    mac.app.wait()
    mac.start_app()
    code, body = mac.api('/api/restore', {})
    check('after a crash: "restore internet" works', code == 200 and wait(lambda: mac.at(HOME), 10) and mac.clean(), body if code != 200 else mac.traces())
    code, body = mac.on()
    out = run(str(mac.chimera), 'recover', ok=False)
    check('recover refuses while a tunnel is up', code == 200 and out.returncode != 0 and 'still up' in out.stderr + out.stdout, out.stderr[-200:])
    mac.app.kill()
    mac.app.wait()
    out = run(str(mac.chimera), 'recover', ok=False)
    check('recover from the terminal', out.returncode == 0 and wait(lambda: mac.at(HOME), 10) and mac.clean(), out.stdout + out.stderr)
    mac.rest()

    # Another server takes over, and nothing leaks in between.
    mac.start_app()
    code, body = mac.api('/api/servers', {'version': 1, 'selected': 0, 'profiles': [{'name': 'Main', 'config': mac.profile}, {'name': 'Spare', 'config': mac.backup}]}, 'PUT')
    check('servers are saved for the administrator only', code == 200 and (STORE / 'servers.dat').stat().st_mode & 0o777 == 0o600 and (STORE / 'servers.dat').stat().st_uid == 0, body if code != 200 else '')
    code, body = mac.api('/api/settings', {'backup': True})
    code, body = mac.on()
    check('ON with a spare server', code == 200 and wait(mac.at, 30, .3), body if code != 200 else '')
    time.sleep(3)
    since = time.time()
    begin = time.monotonic()
    mac.lab('stop', 'srv')
    ok = wait(lambda: mac.at(BACKUP), 100)
    check('the server is off: the spare one takes over', ok, f'{time.monotonic() - begin:.1f} s {mac.status().get("backup")}')
    mac.leaked('changing servers', since)
    (mac.evidence / 'app-log-2.txt').write_text(mac.logs())
    mac.off('OFF after changing servers')
    mac.lab('start', 'srv')
    mac.rest()

    # Two servers in a row.
    mac.api('/api/settings', {'backup': False, 'second_server': 'Spare'})
    direct = lambda: sum(n for k, n in list(mac.wire.seen.items()) if k.startswith('out') and f'> {BACKUP} ' in k)
    before = direct()
    begin = time.monotonic()
    code, body = mac.on()
    check('two servers in a row: ON, websites see the second', code == 200 and wait(lambda: mac.at(BACKUP), 30, .3), body if code != 200 else f'{time.monotonic() - begin:.1f} s')
    check('two servers in a row: IPv6 websites too', wait(lambda: mac.at(BACKUP6, WEB6), 10), mac.fetch(host=WEB6))
    since = time.time()
    mac.blob('two servers in a row')
    check('two servers in a row: keys renewed with both', wait(lambda: mac.status().get('continuous_pq') == 'active', 75), {k: mac.status().get(k) for k in ('continuous_pq', 'second_server', 'second_server_name')})
    mac.leaked('two servers in a row', since)
    check('two servers in a row: nothing goes to the second server directly', direct() == before, f'{direct() - before} packets')
    mac.off('OFF after two servers in a row')
    mac.api('/api/settings', {'second_server': ''})
    mac.rest()

    # Start with the computer.
    code, body = mac.api('/api/settings', {'autostart': True, 'auto_connect': True, 'backup': False})
    check('start with the computer: on', code == 200 and body.get('autostart'), body)
    code, body = mac.api('/api/quit', {})
    check('the app closes', mac.app.wait(30) == 0, body)
    plist = '/Library/LaunchDaemons/dev.chimera.app.plist'
    p = run('launchctl', 'bootstrap', 'system', plist, ok=False)
    running = wait(lambda: (STORE / 'running.json').exists(), 20)
    check('start with the computer: macOS starts it', p.returncode == 0 and running, p.stderr)
    if running:
        check('start with the computer: the VPN comes on by itself', wait(mac.at, 40), run('launchctl', 'print', 'system/dev.chimera.app', ok=False).stdout[:400])
        mac.origin, mac.token = json.loads((STORE / 'running.json').read_text())['url'].split('/#') if '/#' in (STORE / 'running.json').read_text() else json.loads((STORE / 'running.json').read_text())['url'].split('#')
        out = run(str(mac.chimera), '--background', ok=False)
        check('starting it a second time does nothing', out.returncode == 0, out.stderr)
        mac.off('OFF after an automatic start')
        code, body = mac.api('/api/settings', {'autostart': False, 'auto_connect': False})
        check('start with the computer: off', code == 200 and not body.get('autostart') and not Path(plist).exists(), body)
        mac.api('/api/quit', {})
        time.sleep(5)
        check('it stays closed', not (STORE / 'running.json').exists())
        run('launchctl', 'bootout', 'system/dev.chimera.app', ok=False)


def main():
    image, chimera, evidence = (Path(a).resolve() for a in sys.argv[1:4])
    evidence.mkdir(parents=True, exist_ok=True)
    mac = Mac(image, chimera, evidence)
    signal.alarm(1700)
    signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(TimeoutError('the whole test took too long')))
    try:
        scenario(mac)
    except Exception as err:
        check('the test itself ran to the end', False, repr(err))
        if mac.app and mac.app.poll() is None:
            print(mac.logs()[-6000:])
    finally:
        failed = [r for r in results if not r['passed']]
        if failed and mac.app and mac.app.poll() is None:
            print('---- app log', *[l for l in mac.logs().splitlines() if 'DEBUG' not in l][-150:], sep='\n')
            print(json.dumps(mac.traces(), indent=1))
        for p in reversed(procs):
            if p.poll() is None:
                p.kill()
        run('pfctl', '-a', ANCHOR, '-F', 'rules', ok=False)
        scutil('remove State:/Network/Service/chimera/DNS')
        mac.leave()
        run('dscacheutil', '-flushcache', ok=False)
        run('killall', '-HUP', 'mDNSResponder', ok=False)
        for i in ('feth0', 'feth1'):
            run('ifconfig', i, 'destroy', ok=False)
        (evidence / 'results.json').write_text(json.dumps(results, indent=1))
        run('chmod', '-R', 'a+rX', str(evidence), ok=False)
    print(f'{len(results) - len(failed)}/{len(results)} checks passed', flush=True)
    sys.exit(bool(failed) or not results)


if __name__ == '__main__':
    main()
