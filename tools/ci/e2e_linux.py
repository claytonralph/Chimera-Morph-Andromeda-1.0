#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""End-to-end VPN qualification on one Linux host (root, TUN, nftables).

    sudo python3 -B tools/ci/e2e_linux.py SERVER_PACKAGE_DIR APP_PACKAGE_DIR EVIDENCE_DIR

Runs the packaged server and desktop app, unmodified, in separate network
namespaces joined by a simulated ISP:

    client 192.168.50.2 --- isp --- server 198.51.100.10
                             |
                          internet 52.0.0.80 (website and DNS)

Every packet the client puts on its physical link is captured, so anything
that leaves outside the tunnel fails the run. Nothing on the host's own
network is changed. Exits non-zero if any check fails.
"""
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

CLIENT, SERVER, WEB = '192.168.50.2', '198.51.100.10', '52.0.0.80'
PREFIX = f'ce{os.getpid() % 100000}'
NS = {n: f'{PREFIX}-{n}' for n in ('cli', 'isp', 'srv', 'net')}
SETUP = ['CHIMERA_PUBLIC_IPV4=' + SERVER, 'CHIMERA_PUBLIC_IPV6=', 'CHIMERA_EGRESS=eth0', 'SYSTEMCTL=true']
# Networks the client can join: its address and the router's.
SERVER2 = '198.51.100.11'  # the server's second address
PLACES = {'home': (CLIENT, '192.168.50.1'), 'cafe': ('192.168.60.2', '192.168.60.1'), 'hotel': ('192.168.70.2', '192.168.70.1')}
BLOB = 20 * 1024 * 1024

# Website (reports the address it sees) and DNS server for the "internet".
WEB_SERVICE = r'''
import http.server, os, socket, struct, sys, threading
log = open(sys.argv[1], 'a', buffering=1)
def dns():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('52.0.0.80', 53))
    while True:
        q, a = s.recvfrom(4096)
        if len(q) < 17: continue
        i = 12
        while q[i]: i += q[i] + 1
        end = i + 5
        qtype = struct.unpack('>H', q[i+1:i+3])[0]
        log.write('dns %s\n' % a[0])
        ans = b'\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x05\x00\x04' + socket.inet_aton('52.0.0.80') if qtype == 1 else b''
        s.sendto(q[:2] + b'\x81\x80\x00\x01' + struct.pack('>H', bool(ans)) + b'\0\0\0\0' + q[12:end] + ans, a)
threading.Thread(target=dns, daemon=True).start()
def resolver():  # the public address the app uses to tell whether the internet is there
    s = socket.create_server(('1.1.1.1', 443))
    while True: s.accept()[0].close()
threading.Thread(target=resolver, daemon=True).start()
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = bytes(int(self.path[6:])) if self.path.startswith('/blob/') else self.client_address[0].encode()
        self.send_response(200); self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): log.write('http %s %s\n' % (self.client_address[0], self.path))
http.server.ThreadingHTTPServer(('52.0.0.80', 80), H).serve_forever()
'''

# Records every IP packet arriving from the client that is not addressed to the
# VPN server. Protocol-bound packet sockets see received packets only.
CAPTURE = r'''
import ipaddress, select, signal, socket, struct, sys, time
out = open(sys.argv[1], 'a', buffering=1); servers = {socket.inet_aton(a) for a in sys.argv[2:] if ':' not in a}
servers6 = {ipaddress.ip_address(a) for a in sys.argv[2:] if ':' in a}
socks = []
for proto in (0x0800, 0x86dd):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(proto))
    s.setsockopt(socket.SOL_SOCKET, 33, 64 << 20)  # SO_RCVBUFFORCE
    s.bind(('client', proto)); socks.append(s)
total = lost = 0
def report(*_):
    global lost
    for s in socks: lost += struct.unpack('II', s.getsockopt(263, 6, 8))[1]  # PACKET_STATISTICS
    out.write('stats %d %d\n' % (total, lost))
signal.signal(signal.SIGUSR1, report)
out.write('ready\n')
while True:
    for s in select.select(socks, [], [])[0]:
        p = s.recv(128); total += 1
        if p[0] >> 4 == 4:
            if p[16:20] not in servers: out.write('leak %.6f %s proto %d\n' % (time.time(), socket.inet_ntoa(p[16:20]), p[9]))
        elif p[6] == 58 and p[40] in (133, 135, 136): pass  # finding the router on the own link
        else:
            dst = ipaddress.ip_address(p[24:40])
            if not (dst.is_link_local or dst.is_multicast or dst in servers6): out.write('leak %.6f %s ipv6\n' % (time.time(), dst))
'''

FETCH = r'''
import sys, time, urllib.request
t = time.monotonic(); b = urllib.request.urlopen(sys.argv[1], timeout=float(sys.argv[2])).read()
print(len(b) if len(b) > 100 else b.decode(), round(time.monotonic() - t, 2))
'''

results = []
procs = []


def log(msg):
    print(f'[{time.strftime("%H:%M:%S")}] {msg}', flush=True)


def check(name, ok, detail=''):
    results.append({'check': name, 'passed': bool(ok), 'detail': str(detail)[:400]})
    log(f'{"PASS" if ok else "FAIL"}: {name}{" (" + str(detail)[:400] + ")" if detail != "" else ""}')
    if not ok and Lab.explains:
        Lab.explains(name)
    return bool(ok)


def run(*cmd, ok=True, **kw):
    p = subprocess.run(cmd, text=True, capture_output=True, **kw)
    if ok and p.returncode:
        raise RuntimeError(f'{" ".join(cmd)}: {p.stderr.strip() or p.stdout.strip()}')
    return p


def wait(fn, seconds, every=1.0):
    end = time.monotonic() + seconds
    while True:
        v = fn()
        if v or time.monotonic() > end:
            return v
        time.sleep(every)


class Lab:
    explains = None
    servers6 = ()  # the server's IPv6 addresses, in a lab that has them

    def __init__(self, server_pkg, app_pkg, evidence):
        self.work = Path(tempfile.mkdtemp(prefix='chimera-e2e-'))
        self.server_pkg, self.app_pkg, self.evidence = server_pkg, app_pkg, evidence
        # A test starts without memories, wherever this machine keeps settings.
        self.config = self.work / 'config'
        self.config.mkdir()
        os.environ['XDG_CONFIG_HOME'] = str(self.config)
        self.weblog = evidence / 'internet.log'
        self.leaklog = evidence / 'client-link.log'
        self.srv = self.app = None
        Lab.explains = self.explain

    def spawn(self, name, cmd):
        out = open(self.evidence / f'{name}.log', 'ab')
        p = subprocess.Popen(cmd, stdout=out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        procs.append(p)
        return p

    # ---- namespaces
    def network(self):
        for ns in NS.values():
            run('ip', 'netns', 'add', ns)
            run('ip', '-n', ns, 'link', 'set', 'lo', 'up')
        for name, addr, gw, port in (('cli', CLIENT, '192.168.50.1', 'client'), ('srv', SERVER, '198.51.100.1', 'server'), ('net', WEB, '52.0.0.1', 'internet')):
            run('ip', '-n', NS['isp'], 'link', 'add', port, 'type', 'veth', 'peer', 'name', 'eth0', 'netns', NS[name])
            run('ip', '-n', NS['isp'], 'addr', 'add', gw + '/24', 'dev', port)
            run('ip', '-n', NS['isp'], 'link', 'set', port, 'up')
            run('ip', '-n', NS[name], 'addr', 'add', addr + '/24', 'dev', 'eth0')
            run('ip', '-n', NS[name], 'link', 'set', 'eth0', 'up')
            run('ip', '-n', NS[name], 'route', 'add', 'default', 'via', gw, 'dev', 'eth0')
        run('ip', '-n', NS['srv'], 'addr', 'add', SERVER2 + '/24', 'dev', 'eth0')
        run('ip', '-n', NS['net'], 'addr', 'add', '1.1.1.1/32', 'dev', 'lo')
        run('ip', '-n', NS['isp'], 'route', 'add', '1.1.1.1/32', 'via', WEB)
        # A client device, not a router: it must not send stray replies to an
        # address it no longer has back out again.
        run('ip', 'netns', 'exec', NS['cli'], 'sysctl', '-qw', 'net.ipv4.ip_forward=0')
        for addr, gw in list(PLACES.values())[1:]:
            run('ip', '-n', NS['isp'], 'addr', 'add', gw + '/24', 'dev', 'client')
        run('ip', 'netns', 'exec', NS['isp'], 'sysctl', '-qw', 'net.ipv4.ip_forward=1')
        # Each side gets its own resolver file and private runtime state, and
        # cannot reach the host's systemd-resolved or D-Bus.
        self.holder = {}
        for name in ('cli', 'srv'):
            resolv = self.work / f'{name}.resolv.conf'
            resolv.write_text(f'nameserver {WEB}\n')
            script = ('set -e; mount --make-rprivate /; mkdir -p /run/dbus /run/systemd /run/chimera /var/lib/chimera; '
                      'for d in /run/dbus /run/systemd /run/chimera /var/lib/chimera; do mount -t tmpfs tmpfs $d; done; '
                      f'mount --bind {resolv} "$(readlink -f /etc/resolv.conf || echo /etc/resolv.conf)" 2>/dev/null || '
                      f'{{ mkdir -p "$(dirname "$(readlink -m /etc/resolv.conf)")"; cp {resolv} "$(readlink -m /etc/resolv.conf)"; }}; '
                      f'touch {self.work}/{name}.ready; exec sleep infinity')
            p = self.spawn(f'{name}-namespace', ['ip', 'netns', 'exec', NS[name], 'unshare', '-m', 'bash', '-c', script])
            if not wait(lambda n=name: (self.work / f'{n}.ready').exists(), 10, .1):
                raise RuntimeError(f'{name} namespace did not start')
            self.holder[name] = p.pid
        self.spawn('internet-service', ['ip', 'netns', 'exec', NS['net'], sys.executable, '-c', WEB_SERVICE, str(self.weblog)])
        self.network6()
        self.capture = self.spawn('capture', ['ip', 'netns', 'exec', NS['isp'], sys.executable, '-c', CAPTURE, str(self.leaklog), SERVER, SERVER2, *self.servers6])
        if not wait(lambda: self.leaklog.exists() and 'ready' in self.leaklog.read_text(), 10, .1):
            raise RuntimeError('packet capture did not start')
        time.sleep(1)

    def network6(self):
        pass

    def inside(self, name, *cmd):
        return ['nsenter', '-t', str(self.holder[name]), '-m', '-n', '--', *cmd]

    def fetch(self, path='/', host=WEB, timeout=5):
        p = run(*self.inside('cli', sys.executable, '-c', FETCH, f'http://{f"[{host}]" if ":" in host else host}{path}', str(timeout)), ok=False, timeout=timeout + 60)
        return p.stdout.split() if p.returncode == 0 else None

    def move(self, place):
        """The device leaves its network and joins another one."""
        addr, gw = PLACES[place]
        run('ip', '-n', NS['cli'], 'addr', 'flush', 'dev', 'eth0')
        time.sleep(1)
        run('ip', '-n', NS['cli'], 'addr', 'add', addr + '/24', 'dev', 'eth0')
        run('ip', '-n', NS['cli'], 'route', 'add', 'default', 'via', gw, 'dev', 'eth0')

    def online(self, transport, limit):
        """Seconds until browsing works through the tunnel, and whether it is on
        the expected transport soon after."""
        t = time.monotonic()
        ok = wait(lambda: (lambda r: r is not None and r[0] == SERVER)(self.fetch('/', timeout=1)), limit, .2)
        took = time.monotonic() - t
        on = wait(lambda: self.transport() == (transport, True), 15, .5)
        return bool(ok and on), took, f'{took:.1f} s, on {self.transport()[0]}'

    def censor(self, *rules):
        run('ip', 'netns', 'exec', NS['isp'], 'nft', 'delete', 'table', 'inet', 'censor', ok=False)
        if rules:
            body = 'table inet censor { chain forward {\ntype filter hook forward priority 0; policy accept;\n' + ''.join(r + '\n' for r in rules) + '}\n}\n'
            run('ip', 'netns', 'exec', NS['isp'], 'nft', '-f', '-', input=body)

    def leaks(self, since):
        """Client packets sent after `since` that are not to the VPN server."""
        time.sleep(1.5)
        lines = [l.split(None, 2) for l in self.leaklog.read_text().splitlines() if l.startswith('leak ')]
        return [l[2] for l in lines if float(l[1]) >= since]

    def capture_stats(self):
        """(packets seen, packets lost) so far."""
        self.capture.send_signal(signal.SIGUSR1)
        time.sleep(1)
        stats = [l for l in self.leaklog.read_text().splitlines() if l.startswith('stats ')]
        return tuple(map(int, stats[-1].split()[1:])) if stats else (0, -1)

    # ---- server
    def install_server(self):
        self.root = self.work / 'server-root'
        self.root.mkdir()
        env = {**os.environ, 'CHIMERA_ROOT': str(self.root), **dict(v.split('=', 1) for v in SETUP)}
        run('bash', str(self.server_pkg / 'chimera-setup.sh'), '--extra-addresses', SERVER2, env=env)
        self.profile = (self.root / 'etc/chimera/clients/client1.conf').read_text()
        run('ip', 'netns', 'exec', NS['srv'], 'nft', '-f', str(self.root / 'etc/chimera/firewall.nft'))
        run('ip', 'netns', 'exec', NS['srv'], 'bash', str(self.root / 'etc/chimera/firewall.sh'), 'up')

    def start_server(self):
        self.srv = self.spawn('server', self.inside('srv', str(self.root / 'usr/local/sbin/chimera-server'), '--config', str(self.root / 'etc/chimera/server.conf'), '--interface', 'chimera0', '--gateway', 'eth0', '--endurance-probe'))
        up = wait(lambda: self.srv.poll() is not None or 'inet 10.203.71.1' in run('ip', '-n', NS['srv'], 'addr', ok=False).stdout, 20, .3)
        time.sleep(2)
        return bool(up) and self.srv.poll() is None

    def stop(self, p, sig=signal.SIGTERM, seconds=30):
        p.send_signal(sig)
        try:
            return p.wait(seconds)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
            return 'timeout'

    # ---- app
    def start_app(self):
        path = self.evidence / 'app.log'
        start = path.stat().st_size if path.exists() else 0
        self.app = self.spawn('app', self.inside('cli', str(self.app_pkg / 'chimera'), '--no-browser'))
        m = wait(lambda: re.search(r'(http://[\d.]+:\d+)/?#(\S+)', path.read_bytes()[start:].decode(errors='replace')), 20, .2)
        if not m:
            raise RuntimeError('the app did not print its control address')
        self.origin, self.token = m.groups()

    def api(self, path, body=None, timeout=60, method=None):
        """Calls the app's local API from inside the client namespace."""
        code = ('import sys,json,urllib.request,urllib.error\n'
                'd=json.load(sys.stdin)\n'
                'r=urllib.request.Request(d["o"]+d["p"],data=None if d["b"] is None else json.dumps(d["b"]).encode(),method=d["m"],headers={"Authorization":"Bearer "+d["t"],"Origin":d["o"],"Content-Type":"application/json"})\n'
                'try:\n x=urllib.request.build_opener(urllib.request.ProxyHandler({})).open(r,timeout=d["s"]); print(json.dumps([x.status,x.read().decode()]))\n'
                'except urllib.error.HTTPError as e: print(json.dumps([e.code,e.read().decode()]))\n')
        p = run(*self.inside('cli', sys.executable, '-c', code), input=json.dumps({'o': self.origin, 't': self.token, 'p': path, 'b': body, 's': timeout, 'm': method or ('GET' if body is None else 'POST')}), ok=False, timeout=timeout + 20)
        if p.returncode:
            return 0, p.stderr[-300:]
        status, text = json.loads(p.stdout)
        try:
            return status, json.loads(text)
        except ValueError:
            return status, text

    def status(self):
        code, s = self.api('/api/status', timeout=10)
        return s if code == 200 and isinstance(s, dict) else {}

    def transport(self):
        ap = self.status().get('autopilot') or {}
        return ap.get('active', ''), bool(ap.get('healthy'))

    def forget(self):
        """Networks blocked for a test must not count as remembered later."""
        (self.config / 'Chimera/autopilot-memory.json').unlink(missing_ok=True)

    def ready(self):
        return (self.status().get('autopilot') or {}).get('ready') or []

    def ping(self):
        """Starts asking the server ten times a second through the tunnel."""
        path = self.work / 'ping.log'
        path.unlink(missing_ok=True)
        with open(path, 'wb') as out:
            p = subprocess.Popen(self.inside('cli', 'ping', '-D', '-i', '0.1', '10.203.71.1'), stdout=out, stderr=subprocess.STDOUT)
        procs.append(p)
        return p, path

    @staticmethod
    def longest_gap(path, since):
        """The longest time without an answer after `since`, in seconds."""
        at = [float(m) for m in re.findall(r'^\[([\d.]+)\].*bytes from', path.read_text(), re.M)]
        at = [since] + [t for t in at if t >= since] + [time.time()]
        return max(b - a for a, b in zip(at, at[1:]))

    def connect(self):
        return self.api('/api/connect', {'config': self.profile, 'require_full_tunnel': True, 'require_netguard': True, 'require_dns_protection': True, 'require_continuous_pq': True})

    def tunnelled(self):
        r = self.fetch('/', timeout=4)
        return r is not None and r[0] == SERVER

    def decisions(self):
        """What Autopilot logged lately."""
        return [str(l) for l in self.api('/api/logs', timeout=10)[1]['lines'] if 'Autopilot' in str(l)]

    def explain(self, name):
        """Prints what Autopilot decided lately, after a failed check."""
        try:
            print(f'---- Autopilot before "{name}"', *self.decisions()[-30:], sep='\n', flush=True)
        except Exception as e:  # evidence only
            log(f'no app log: {e}')

    def save_logs(self, name):
        try:
            code, body = self.api('/api/logs', timeout=10)
            if code == 200:
                (self.evidence / f'{name}.txt').write_text('\n'.join(body['lines']) + '\n')
        except Exception as e:  # evidence only
            log(f'could not save app log: {e}')

    def cleanup(self):
        for p in reversed(procs):
            if p.poll() is None:
                p.kill()
        for p in procs:
            p.wait()
        for ns in NS.values():
            run('ip', 'netns', 'del', ns, ok=False)
        shutil.rmtree(self.work, ignore_errors=True)


def traffic(lab, label):
    r = lab.fetch('/')
    check(f'{label}: website reached through the VPN server', r and r[0] == SERVER, r)
    r = lab.fetch(f'/blob/{BLOB}', timeout=60)
    check(f'{label}: 20 MiB download is complete', r and int(r[0]) == BLOB, f'{BLOB * 8 / 1e6 / max(float(r[1]), .01):.0f} Mbit/s' if r else 'failed')


def blocking_and_speed(lab):
    """Ads and trackers, blocked by the server for this device; the speed test."""
    def address(name):
        return run(*lab.inside('cli', sys.executable, '-c', f'import socket; print(socket.gethostbyname("{name}"))'), ok=False).stdout.strip()

    (lab.work / 'blocklist').write_text('\n'.join(['0.0.0.0 ads.example.test'] + [f'0.0.0.0 filler{n}.example.org' for n in range(1500)]))
    run(*lab.inside('srv', 'cp', str(lab.work / 'blocklist'), '/var/lib/chimera/blocklist'))
    check('ads: not blocked before', address('ads.example.test'))
    lab.api('/api/settings', {'block_ads': True})
    on = wait(lambda: (lambda b: b if b.get('state') == 'on' else None)(lab.status().get('blocking') or {}), 20)
    check('ads: the server blocks for this device', on and on['names'] > 1500, on or lab.status().get('blocking'))
    check('ads: an address on the list is not found', not address('ads.example.test') and not address('x.ads.example.test'), address('ads.example.test'))
    check('ads: other addresses are', address('shop.example.test'))
    lab.api('/api/settings', {'block_ads': False})
    check('ads: switched off again', wait(lambda: address('ads.example.test'), 10), lab.status().get('blocking'))

    lab.api('/api/speed', {})
    result = wait(lambda: (lambda r: r if not r.get('running') else None)(lab.api('/api/speed')[1]), 60, .5) or {}
    check('speed test', result.get('ping', 0) >= 1 and result.get('download', 0) > 1 and result.get('upload', 0) > 1 and not result.get('error'), result)


def scenario(lab):
    lab.network()
    before = wait(lab.fetch, 15)
    check('baseline: the website is reachable without the VPN', before and before[0] == CLIENT, before)
    # Proves the leak check can see a leak; without this an idle capture would pass.
    seen = lab.leaks(0)
    if not check('leak capture sees unprotected traffic', seen, f'{len(seen)} packets'):
        return
    resolver = run(*lab.inside('cli', 'cat', '/etc/resolv.conf')).stdout
    rules = run(*lab.inside('cli', 'ip', 'rule')).stdout

    lab.install_server()
    if not check('packaged server installs from chimera-setup.sh and starts', lab.start_server()):
        return
    lab.start_app()
    code, body = lab.connect()
    if not check('app connects with full tunnel, kill switch, VPN DNS and post-quantum required', code == 200, code if code == 200 else body):
        return
    since = time.time()
    s = wait(lambda: (lambda x: x if x.get('connected') and (x.get('autopilot') or {}).get('healthy') else None)(lab.status()), 40) or lab.status()
    check('status reports kill switch and VPN DNS active', s.get('kill_switch') and s.get('vpn_dns_configured'), s.get('readiness', {}))
    check('direct UDP is used on an open network', wait(lambda: lab.transport() == ('direct', True), 20), lab.transport())
    traffic(lab, 'direct UDP')
    lab.weblog.open('a').write('--- vpn dns\n')
    r = lab.fetch('/', host='example.test')
    seen = [l for l in lab.weblog.read_text().split('--- vpn dns\n')[-1].splitlines() if l.startswith('dns')]
    check('names resolve through the VPN server only', r and r[0] == SERVER and seen and set(seen) == {f'dns {SERVER}'}, f'{r} {sorted(set(seen))}')
    pq = wait(lambda: (lambda x: x if x.get('continuous_pq') == 'active' and x.get('pq_renewals', 0) >= 1 else None)(lab.status()), 75)
    leaked = lab.leaks(since)
    check('no packet left the client outside the tunnel on an open network', not leaked, f'{len(leaked)} leaked {leaked[:3]}')
    check('post-quantum key renewal completes', pq, (pq or lab.status()).get('continuous_pq'))
    traffic(lab, 'after key renewal')

    # Hiding traffic patterns: the server follows the app, and nothing breaks.
    def hiding(mode, both):
        code, body = lab.api('/api/settings', {'hiding': mode})
        for _ in range(3):
            lab.fetch('/')
        s = wait(lambda: (lambda h: h if h.get('mode') == mode and h.get('both_ways') is both else None)(lab.status().get('hiding') or {}), 10)
        return check(f'hiding traffic patterns: {mode}', code == 200 and s, s or f'{code} {body} {lab.status().get("hiding")}'), s or {}
    _, before = hiding('strong', True)
    traffic(lab, 'while hiding')
    now = lab.status().get('hiding') or {}
    check('while hiding: empty packets are mixed in', now.get('covers', 0) > before.get('covers', 0), now)
    p, path = lab.ping()
    time.sleep(12)
    p.send_signal(signal.SIGINT)
    p.wait()
    took = sorted(float(m) for m in re.findall(r'time=([\d.]+)', path.read_text()))
    check('while hiding: a steady stream is delayed by less than 50 ms and loses nothing', len(took) >= 100 and took[len(took) // 2] < 50, f'{len(took)} answers, median {took[len(took) // 2] if took else 0:.0f} ms, slowest {took[-1] if took else 0:.0f} ms')
    if not os.environ.get('CHIMERA_E2E_KEEP_HIDING'):
        hiding('off', False)

    blocking_and_speed(lab)

    # Repeated ON/OFF: every admission must confirm its protection.
    refused = []
    for _ in range(20):
        lab.api('/api/disconnect', {})
        code, body = lab.connect()
        if code != 200:
            refused.append(f'{code} {str(body).strip()}')
    check('20 OFF/ON cycles are all accepted', not refused, refused)
    if refused:
        lab.connect()
    wait(lab.tunnelled, 30)
    since = time.time()

    # Censor 1: plain VPN ports blocked.
    ports = ', '.join(sorted(set(re.findall(r'[\d.]+:(\d+)', ' '.join(l for l in lab.profile.splitlines() if l.startswith('Endpoint'))))))
    lab.censor(f'iifname "client" udp dport {{ {ports} }} drop')
    t = time.monotonic()
    ok = wait(lambda: (lambda a: a[0] in ('quic', 'http3', 'tls') and a[1])(lab.transport()) and lab.tunnelled(), 120)
    check('plain VPN blocked: moves to a disguised transport', ok, f'{lab.transport()[0]} after {time.monotonic() - t:.0f} s')
    traffic(lab, 'plain VPN blocked')

    # Censor 2: all UDP blocked.
    lab.censor('iifname "client" meta l4proto udp drop')
    t = time.monotonic()
    ok = wait(lambda: lab.transport() == ('tls', True) and lab.tunnelled(), 240)
    check('all UDP blocked: moves to TLS on TCP 443', ok, f'{lab.transport()[0]} after {time.monotonic() - t:.0f} s')
    traffic(lab, 'all UDP blocked')
    lab.censor()

    # Kill switch while the server is down, then recovery without help.
    lab.save_logs('app-log-before-outage')
    check('server stops cleanly', lab.stop(lab.srv) == 0, lab.srv.returncode)
    down = [lab.fetch('/', timeout=3) for _ in range(5)]
    check('server down: browsing is blocked', not any(down), down)
    check('server restarts', lab.start_server())
    t = time.monotonic()
    ok = wait(lab.tunnelled, 240)
    check('connection recovers by itself after the server returns', ok, f'{time.monotonic() - t:.0f} s')
    leaked = lab.leaks(since)
    check('no packet left the client outside the tunnel while blocked or recovering', not leaked, f'{len(leaked)} leaked {leaked[:3]}')

    # Ready tunnels: cut the path in use and time the hop to another one.
    lab.api('/api/disconnect', {})
    lab.forget()
    lab.censor()
    since = time.time()
    lab.connect()
    lab.online('direct', 60)
    check('two other tunnels are kept ready', wait(lambda: len(lab.ready()) == 2, 20, .5), lab.ready())
    time.sleep(12)
    pinger, path = lab.ping()
    time.sleep(3)
    udp = 'iifname "client" meta l4proto udp drop'
    for name, blocks, settle in (
            ('the first server address is blocked', [f'ip daddr {SERVER} drop'], 25),
            ('the other server address is blocked instead', [f'ip daddr {SERVER2} drop'], 25),
            ('all UDP is blocked', [udp], 30),
            ('all UDP and the first address are blocked', [udp, f'ip daddr {SERVER} drop'], 30),
            ('all UDP and the other address are blocked', [udp, f'ip daddr {SERVER2} drop'], 30)):
        cut = time.time()
        lab.censor(*blocks)
        time.sleep(settle)
        gap = lab.longest_gap(path, cut)
        limit = 8 if len(blocks) > 1 else 6  # two blocks at once can take every ready tunnel: a new one is opened
        check(f'{name}: working again within {limit} s', gap <= limit, f'{gap:.1f} s, now on {lab.transport()[0]}, ready {lab.ready()}')
    lab.save_logs('app-log-hops')
    pinger.kill()
    lab.api('/api/disconnect', {})
    lab.forget()
    lab.censor()
    lab.connect()
    lab.online('direct', 60)
    time.sleep(20)
    pinger, path = lab.ping()
    time.sleep(2)
    # Weak Wi-Fi: one packet in ten is lost each way.
    cut = time.time()
    lab.censor('numgen random mod 10 == 0 drop')
    time.sleep(90)
    gap = lab.longest_gap(path, cut)
    # Trying another transport because the line got worse is fine; taking a
    # working path for dead is not.
    alarms = [l for l in lab.decisions() if 'went silent' in l and l[:8] >= time.strftime('%H:%M:%S', time.localtime(cut))]
    check('10% packet loss: a working path is never taken for dead', not alarms and gap <= 2, f'{len(alarms)} false alarms in 90 s, longest gap {gap:.1f} s')
    pinger.kill()
    leaked = lab.leaks(since)
    check('no packet left the client outside the tunnel while hopping', not leaked, f'{len(leaked)} leaked {leaked[:3]}')

    # Moving between networks, connected all the time and with OFF/ON.
    lab.api('/api/disconnect', {})
    lab.forget()
    lab.censor(*(f'iifname "client" ip saddr {PLACES[p][0]} meta l4proto udp drop' for p in ('cafe', 'hotel')))
    since = time.time()
    lab.connect()
    ok, _, how = lab.online('direct', 60)
    check('home: connects on direct UDP', ok, how)
    time.sleep(25)
    lab.move('cafe')
    ok, took, how = lab.online('tls', 120)
    check('moves to a network that blocks UDP while connected: back within 25 s', ok and took <= 25, how)
    traffic(lab, 'after moving')
    lab.move('home')
    ok, took, how = lab.online('direct', 120)
    check('moves back home while connected: back on direct UDP within 25 s', ok and took <= 25, how)
    # A socket or carrier that does not survive a move shows only now and then.
    slow = []
    for n in range(8):
        for place, transport in (('cafe', 'tls'), ('home', 'direct')):
            lab.move(place)
            ok, took, how = lab.online(transport, 60)
            if not ok or took > 25:
                slow.append(f'{n} {place}: {how}')
                lab.explain(slow[-1])
    check('eight more round trips between the two networks', not slow, slow)
    leaked = lab.leaks(since)
    check('no packet left the client outside the tunnel while moving', not leaked, f'{len(leaked)} leaked {leaked[:3]}')
    lab.api('/api/disconnect', {})
    lab.move('cafe')
    lab.connect()
    ok, took, how = lab.online('tls', 120)
    check('second visit: connects within 10 s on the transport that worked', ok and took <= 10, how)
    lab.api('/api/disconnect', {})
    lab.move('hotel')
    lab.connect()
    ok, took, how = lab.online('tls', 120)
    check('first visit to a network that blocks UDP: connects within 20 s', ok and took <= 20, how)
    lab.api('/api/disconnect', {})
    lab.move('home')
    lab.censor()
    lab.connect()
    wait(lab.tunnelled, 60)

    # Crash: the block must survive the app, and recover must undo it.
    lab.save_logs('app-log-before-crash')
    since = time.time()
    run('pkill', '-KILL', '-f', str(lab.app_pkg / 'chimera') + ' --no-browser')
    lab.app.wait()
    after = [lab.fetch('/', timeout=3) for _ in range(5)]
    check('app killed: browsing stays blocked', not any(after), after)
    leaked = lab.leaks(since)
    check('app killed: no packet leaves outside the tunnel', not leaked, f'{len(leaked)} leaked {leaked[:3]}')
    p = run(*lab.inside('cli', str(lab.app_pkg / 'chimera'), 'recover'), ok=False)
    r = lab.fetch('/')
    check('recover restores normal networking', p.returncode == 0 and r and r[0] == CLIENT, p.stdout[-200:] + p.stderr[-200:])
    check('recover restores the resolver', run(*lab.inside('cli', 'cat', '/etc/resolv.conf')).stdout == resolver)

    seen, lost = lab.capture_stats()
    check('packet capture ran throughout and lost nothing', seen > 1000 and lost == 0, f'{seen} seen, {lost} lost')

    # Crash again, but come back through the app itself.
    def crash_and_reopen(name):
        lab.start_app()
        code, body = lab.connect()
        check(f'{name}: connects', code == 200 and wait(lab.tunnelled, 120), code if code == 200 else body)
        since = time.time()
        run('pkill', '-KILL', '-f', str(lab.app_pkg / 'chimera') + ' --no-browser')
        lab.app.wait()
        lab.start_app()
        check(f'{name}: the reopened app reports the block', lab.status().get('blocked_by_earlier_session') is True)
        return since

    since = crash_and_reopen('crash, then ON')
    code, body = lab.connect()
    check('crash, then ON: reconnects', code == 200 and wait(lab.tunnelled, 120), code if code == 200 else body)
    check('crash, then ON: no longer reported as blocked', lab.status().get('blocked_by_earlier_session') is False)
    code, _ = lab.api('/api/restore', {})
    check('restore is refused while the VPN is on', code == 409 and lab.tunnelled(), code)
    leaked = lab.leaks(since)
    check('crash, then ON: nothing leaks from crash to reconnect', not leaked, f'{len(leaked)} leaked {leaked[:3]}')
    lab.api('/api/disconnect', {})
    lab.stop(lab.app)

    crash_and_reopen('crash, then Restore internet')
    code, body = lab.api('/api/restore', {})
    r = lab.fetch('/')
    check('crash, then Restore internet: normal networking returns', code == 200 and r and r[0] == CLIENT, r if code == 200 else body)
    check('crash, then Restore internet: the resolver is restored', run(*lab.inside('cli', 'cat', '/etc/resolv.conf')).stdout == resolver)
    lab.stop(lab.app)

    # A clean second session, disconnect and exit.
    lab.start_app()
    code, body = lab.connect()
    check('reconnects after recovery', code == 200 and wait(lab.tunnelled, 120), code if code == 200 else body)
    code, body = lab.api('/api/disconnect', {})
    r = lab.fetch('/')
    check('OFF returns to normal networking', code == 200 and r and r[0] == CLIENT, r if code == 200 else body)
    # The app turns the VPN on by itself when it is told to.
    lab.api('/api/servers', {'version': 1, 'profiles': [{'name': 'Home', 'config': lab.profile.strip()}], 'selected': 0}, method='PUT')
    lab.api('/api/settings', {'auto_connect': True})
    lab.stop(lab.app)
    lab.start_app()
    check('connects by itself when the app starts', wait(lab.tunnelled, 60, .5))
    second = run(*lab.inside('cli', str(lab.app_pkg / 'chimera')), ok=False, timeout=30)
    check('starting the app again shows the running one', second.returncode == 0 and f'{lab.origin}#{lab.token}' in second.stdout, second.returncode)
    lab.api('/api/settings', {'auto_connect': False})
    code, body = lab.api('/api/disconnect', {})
    r = lab.fetch('/')
    check('OFF works after it', code == 200 and r and r[0] == CLIENT, r if code == 200 else body)
    lab.save_logs('app-log-final')
    check('app exits cleanly', lab.stop(lab.app) == 0, lab.app.returncode)
    left = [n for n, now, was in (('resolver', run(*lab.inside('cli', 'cat', '/etc/resolv.conf')).stdout, resolver),
                                  ('routing rules', run(*lab.inside('cli', 'ip', 'rule')).stdout, rules),
                                  ('firewall', run(*lab.inside('cli', 'nft', 'list', 'ruleset')).stdout, '')) if now != was]
    check('nothing is left behind on the client', not left, f'{left} {run(*lab.inside("cli", "ip", "rule")).stdout.split(chr(10))}' if left else '')
    check('server stops cleanly at the end', lab.stop(lab.srv) == 0, lab.srv.returncode)


def main():
    if len(sys.argv) != 4 or os.geteuid() != 0:
        raise SystemExit(__doc__)
    server_pkg, app_pkg, evidence = (Path(a).resolve() for a in sys.argv[1:])
    evidence.mkdir(parents=True, exist_ok=True)
    versions = [run(str(server_pkg / 'chimera-server'), 'version').stdout.strip(), run(str(app_pkg / 'chimera'), 'version').stdout.strip()]
    log(f'{versions} on {os.uname().machine} Linux {os.uname().release}')
    lab = Lab(server_pkg, app_pkg, evidence)
    try:
        scenario(lab)
    except Exception as e:
        check('scenario completed', False, repr(e))
    finally:
        lab.cleanup()
    failed = [r for r in results if not r['passed']]
    for f in sorted(evidence.iterdir()) if failed else []:
        # The control address holds a local access token; leave it out.
        lines = [l for l in f.read_text(errors='replace').splitlines() if 'DEBUG' not in l and '#' not in l]
        print(f'---- {f.name} (end)', *lines[-25:], sep='\n', flush=True)
    (evidence / 'results.json').write_text(json.dumps({'versions': versions, 'machine': os.uname().machine, 'kernel': os.uname().release, 'results': results}, indent=1) + '\n')
    log(f'{len(results) - len(failed)} of {len(results)} checks passed')
    return 1 if failed or not results else 0


if __name__ == '__main__':
    sys.exit(main())
