#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""End-to-end VPN qualification of the Android app (root on Linux with KVM).

    sudo --preserve-env=ANDROID_HOME,HOME python3 -B tools/ci/e2e_android.py SERVER_PACKAGE APK PHONE_FETCH EVIDENCE_DIR [use|always-on|scan]

PHONE_FETCH is phone_fetch.go, built for Linux.

An emulated phone with the packaged app, unmodified, sits in a network
namespace of its own. Its only way out is a router with two VPN servers and a
website behind it (see mac_lab_server.py); everything on that line is recorded.
"""
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).parent))
import e2e_linux as e  # noqa: E402
import e2e_ipv6_linux as e6  # noqa: E402
import mac_lab_server as lab  # noqa: E402
from e2e_backup_linux import BACKUP  # noqa: E402

PHONE, HOME, APP = 'phone', '192.168.50.2', 'dev.chimera.app'
NOISE = '9.9.9.9'  # nobody but the noise maker talks to it
BLOB = 20 * 1024 * 1024
CAMERA = Path('/dev/video0')  # a loopback device: whatever is played there, the phone sees
FILM = Path('/tmp/chimera-film.pgm')
FETCH = '/data/local/tmp/fetch'
SDK = os.environ['ANDROID_HOME']
ADB = f'{SDK}/platform-tools/adb'
USER = os.environ.get('SUDO_USER', 'runner')
results, procs = [], []


def log(text):
    print(f'[{time.strftime("%H:%M:%S")}] {text}', flush=True)


def check(name, ok, detail=''):
    results.append({'check': name, 'passed': bool(ok), 'detail': str(detail)[:600]})
    log(f'{"PASS" if ok else "FAIL"}: {name}{f" ({str(detail)[:600]})" if detail != "" else ""}')
    return bool(ok)


def inside(*cmd, timeout=60, **kw):
    try:
        return subprocess.run(['ip', 'netns', 'exec', PHONE, *cmd], text=True, capture_output=True, timeout=timeout, errors='replace', **kw)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, 124, '', 'timeout')


def adb(*args, timeout=60):
    return inside(ADB, *args, timeout=timeout)


def program(command, timeout=60):
    """As an ordinary program; Android's block does not hold for root."""
    return adb('shell', 'su', '2000', 'sh', '-c', shlex.quote(command), timeout=timeout).stdout


def shell(command, timeout=60):
    return adb('shell', command, timeout=timeout).stdout


wait = e.wait


class Phone:
    def __init__(self, apk, fetcher, evidence):
        self.apk, self.fetcher, self.evidence = apk, fetcher, evidence
        self.origin = self.token = self.why = ''
        self.unread = 0

    # ---- the machine
    def network(self):
        e.run('ip', 'netns', 'add', PHONE)
        e.run('ip', 'link', 'add', 'eth0lab', 'type', 'veth', 'peer', 'name', 'eth0', 'netns', PHONE)
        e.run('ip', '-n', PHONE, 'addr', 'add', HOME + '/24', 'dev', 'eth0')
        for dev in ('lo', 'eth0'):
            e.run('ip', '-n', PHONE, 'link', 'set', dev, 'up')
        e.run('ip', '-n', PHONE, 'route', 'add', 'default', 'via', '192.168.50.1')

    def record(self):
        self.pcap = self.evidence / 'line.txt'
        procs.append(subprocess.Popen(['ip', 'netns', 'exec', PHONE, 'tcpdump', '-n', '-tt', '-l', '-i', 'eth0', '-s', '300', f'src host {HOME} and not arp'],
                                      stdout=open(self.pcap, 'wb'), stderr=subprocess.DEVNULL))

    def play(self, picture):
        """Shows the camera one picture, 640 by 480 grey points."""
        new = FILM.with_suffix('.new')
        new.write_bytes(b'P5 640 480 255\n' + bytes(picture))
        new.rename(FILM)

    def boot(self):
        if CAMERA.exists():
            self.play(b'\x50' * (640 * 480))
            procs.append(subprocess.Popen(['ffmpeg', '-loglevel', 'error', '-re', '-f', 'image2', '-loop', '1', '-framerate', '15', '-i', str(FILM), '-vf', 'format=yuyv422', '-f', 'v4l2', str(CAMERA)],
                                          stdin=subprocess.DEVNULL, stdout=open(self.evidence / 'film.log', 'wb'), stderr=subprocess.STDOUT))
            time.sleep(2)
        env = f'HOME={os.environ["HOME"]} ANDROID_HOME={SDK} ANDROID_SDK_ROOT={SDK} ANDROID_AVD_HOME={os.environ["ANDROID_AVD_HOME"]}'.split()
        cmd = [f'{SDK}/emulator/emulator', '-avd', 'phone', '-no-window', '-no-audio', '-no-boot-anim', '-no-snapshot', '-no-metrics', '-gpu', 'swiftshader_indirect',
               '-memory', '3072', '-cores', '2', '-camera-back', 'webcam0' if CAMERA.exists() else 'none', '-camera-front', 'none', '-dns-server', e.WEB, '-accel', 'on']
        procs.append(subprocess.Popen(['ip', 'netns', 'exec', PHONE, 'sudo', '-u', USER, 'env', *env, *cmd], stdout=open(self.evidence / 'emulator.log', 'wb'), stderr=subprocess.STDOUT))
        adb('start-server')
        return self.booted(420)

    def booted(self, seconds):
        ok = wait(lambda: shell('getprop sys.boot_completed', 10).strip() == '1', seconds, 2)
        adb('root')
        time.sleep(3)
        adb('wait-for-device', timeout=60)
        shell('settings put global window_animation_scale 0; settings put global transition_animation_scale 0; settings put global animator_duration_scale 0; svc power stayon true; input keyevent 82; settings put global hide_error_dialogs 1')
        # The first minute after the start is the busiest.
        wait(lambda: float((shell('cat /proc/loadavg') or '9').split()[0]) < 3, 90, 3)
        if self.find('Wait', 1):
            self.tap('Wait', 1)
        return ok

    # ---- as a person
    def screen(self):
        """Everything readable on the screen, and where it is."""
        shell('uiautomator dump /data/local/tmp/ui.xml')
        raw = shell('cat /data/local/tmp/ui.xml')
        try:
            root = ET.fromstring(raw[raw.index('<?xml'):])
        except (ValueError, ET.ParseError):
            return []
        out = []
        for n in root.iter('node'):
            text = n.get('text') or n.get('content-desc') or ''
            box = [int(x) for x in re.findall(r'\d+', n.get('bounds', ''))]
            if text and len(box) == 4 and box[2] > box[0] and box[3] > box[1]:
                out.append((text, (box[0] + box[2]) // 2, (box[1] + box[3]) // 2, n.get('package')))
        return out

    def find(self, pattern, seconds=15):
        def look():
            return next((x for x in self.screen() if re.fullmatch(pattern, x[0].strip(), re.I)), None)
        return wait(look, seconds, .5)

    def tap(self, pattern, seconds=15):
        at = self.find(pattern, seconds)
        if at:
            shell(f'input tap {at[1]} {at[2]}')
        return bool(at)

    def shot(self, name):
        with open(self.evidence / f'{name}.png', 'wb') as f:
            subprocess.run(['ip', 'netns', 'exec', PHONE, ADB, 'exec-out', 'screencap', '-p'], stdout=f, timeout=60, check=False)

    def drawn(self, columns=110):
        """The screen as text, for a log without pictures."""
        raw = subprocess.run(['ip', 'netns', 'exec', PHONE, ADB, 'exec-out', 'screencap'], capture_output=True, timeout=60, check=False).stdout
        w, h = int.from_bytes(raw[:4], 'little'), int.from_bytes(raw[4:8], 'little')
        head, step = len(raw) - w * h * 4, max(1, w // columns)
        return '\n'.join(''.join(' .:-=+*#%@'[raw[head + (y * w + x) * 4 + 1] * 9 // 255] for x in range(0, w - step, step)) for y in range(0, h, step * 2))

    def fetch(self, host=e.WEB, seconds=4):
        out = program(f'{FETCH} {seconds} http://{f"[{host}]" if ":" in host else host}/', seconds + 15)
        if out.startswith('failed:') or not out.strip():
            self.why = out.strip()
            return None
        return out.split()[0]

    def at(self, server=e.SERVER, host=e.WEB):
        return self.fetch(host, 3) == server

    def blob(self, name, host=e.WEB):
        out = program(f'{FETCH} 120 http://{f"[{host}]" if ":" in host else host}/blob/{BLOB}', 140)
        check(f'{name}: 20 MiB download is complete', out.startswith(f'-\n{BLOB} '), out.strip().replace(f'-\n{BLOB}', '') + ' Mbit/s')

    def names(self):
        lab.names_asked_by()
        name = f'n{time.monotonic_ns()}.example.test'
        out = program(f'ping -c 1 -W 1 {name} 2>&1', 30)
        path = self.evidence / 'names.txt'
        path.write_text(name)
        return e.WEB in out, lab.names_asked_by()

    # ---- the app's own page, for what is not worth tapping
    def attach(self, seconds=30):
        raw = wait(lambda: shell(f'cat /data/data/{APP}/files/Chimera/running.json 2>/dev/null'), seconds)
        m = re.search(r'(http://127\.0\.0\.1:(\d+))/?#([^"]+)', raw or '')
        if not m:
            return False
        self.origin, port, self.token = m.groups()
        adb('forward', '--remove-all')
        adb('forward', f'tcp:{port}', f'tcp:{port}')
        return bool(self.status())

    def api(self, path, body=None, method=None, seconds=90):
        cmd = ['curl', '-s', '-m', str(seconds), '-w', '\n%{http_code}', '-X', method or ('GET' if body is None else 'POST'), '-H', 'Authorization: Bearer ' + self.token, '-H', 'Origin: ' + self.origin]
        if body is not None:
            cmd += ['-H', 'Content-Type: application/json', '--data-binary', '@-']
        p = inside(*cmd, self.origin + path, timeout=seconds + 10, input=None if body is None else json.dumps(body))
        text, _, code = p.stdout.rpartition('\n')
        try:
            return int(code or 0), json.loads(text)
        except ValueError:
            return int(code or 0), text

    def status(self):
        s = self.api('/api/status', seconds=10)[1]
        return s if isinstance(s, dict) else {}

    def on(self):
        return self.api('/api/connect', {'config': self.profile, 'require_full_tunnel': True, 'require_netguard': True, 'require_dns_protection': True, 'require_continuous_pq': True})

    def transport(self):
        a = self.status().get('autopilot') or {}
        return a.get('active', ''), bool(a.get('healthy'))

    def logs(self):
        b = self.api('/api/logs')[1]
        return '\n'.join(l for l in b.get('lines', []) if 'DEBUG' not in l) if isinstance(b, dict) else str(b)

    def look(self):
        print(shell(f'ip -4 addr; ip rule; for t in eth0 wlan0 tun0; do echo "== $t"; ip route show table $t; done; ping -c 1 -W 2 -I wlan0 10.0.2.2; ping -c 1 -W 2 -I eth0 10.0.2.2; {FETCH} 3 http://{e.WEB}/; dumpsys connectivity | grep -E "NetworkAgentInfo|Active default" | cut -c1-400; logcat -d | grep -iE "wificond|Wifi.*(disconnect|connect)|DcTracker|DataNetwork" | tail -15')[-9000:],
              self.logs()[-2500:] if self.token else '', sep='\n')

    def launch(self):
        shell(f'am start -W -n {APP}/.MainActivity')

    def noise(self):
        loop = f'{FETCH} noise http://{NOISE}/ & while true; do ping -c 1 -W 1 {NOISE} >/dev/null; ping -c 1 -W 1 leak$RANDOM.noise.test >/dev/null 2>&1; done'
        procs.append(subprocess.Popen(['ip', 'netns', 'exec', PHONE, ADB, 'shell', 'su', '2000', 'sh', '-c', shlex.quote(loop)],
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))

    def leaked(self, name, since, names=True):
        """Android's own checks of the network go past every VPN; programs may not."""
        time.sleep(1)
        lines = [l for l in self.pcap.read_text(errors='replace').splitlines() if re.match(r'\d+\.\d+ ', l) and float(l.split()[0]) >= since]
        ours = {e.SERVER, e.SERVER2, BACKUP}
        bad = [l for l in lines if NOISE in l or names and ('noise.test' in l or 'example.test' in l)]
        other = {re.sub(r'.* > ([\d.]+?)(?:\.(\d+))?: (\w+).*', lambda m: f'{m[1]}:{m[2] or m[3]}' if m[1].count('.') == 3 else m[0], l) for l in lines if not any(re.search(f'> {re.escape(a)}[.:]', l) for a in ours)}
        check(f'{name}: no program got past the tunnel', not bad and len(lines) > 0, f'{len(bad)} {bad[:2]}; {len(lines)} packets; of Android itself: {sorted(other)[:6]}')


def scenario(p, package, part):
    lab.OUT.mkdir(exist_ok=True)
    p.network()
    # mac_lab_server moves "eth0" into the router's namespace; here that is one
    # end of the phone's cable.
    e.run('ip', 'link', 'set', 'eth0lab', 'name', 'cable0')
    lab.CARD = 'cable0'
    lab.network()
    profiles = {n: lab.install(n, package).strip() for n in lab.SERVERS}
    p.profile, p.spare = profiles['srv'], profiles['srv2']
    e.run('ip', '-n', lab.ISP, 'route', 'add', NOISE, 'via', e.WEB)
    e.run('ip', '-n', lab.WEB, 'addr', 'add', NOISE + '/32', 'dev', 'lo')
    p.record()
    if not check('the phone starts', p.boot(), shell('getprop ro.build.version.release').strip()):
        print((p.evidence / 'emulator.log').read_text(errors='replace')[-5000:], adb('devices').stdout, inside('ss', '-tlnp').stdout)
        return
    adb('push', str(p.fetcher), FETCH)
    shell(f'chmod 755 {FETCH}')
    if not check('baseline: websites open without the VPN', wait(lambda: p.at(HOME), 90, 2), p.fetch() or p.why):
        print(shell('ip addr; ip rule; ip route show table all | head -40; dumpsys connectivity | head -60'))
        return
    check('names without the VPN', wait(lambda: p.names()[0], 30), p.names())
    print('browser part:', shell('dumpsys package com.google.android.webview | grep versionName').split())

    if part == 'use':
        # The emulated phone itself does not always survive this; then the same
        # with the VPN on would say nothing about the app. A restart helps.
        for _ in range(4):
            fine = True
            for command in ('svc wifi disable', 'svc wifi enable'):
                shell(command)
                time.sleep(4)
                fine = fine and wait(lambda: p.at(HOME), 40, 1)
            if fine:
                break
            log('the emulated phone lost its network by itself; restarting it')
            adb('reboot')
            time.sleep(20)
            p.booted(300)
        for name, command in (('mobile network', 'svc wifi disable'), ('Wi-Fi again', 'svc wifi enable')):
            shell(command)
            time.sleep(4)
            if not check(f'baseline: {name}, without the app', wait(lambda: p.at(HOME), 60, 1), p.fetch() or p.why):
                p.look()

    r = adb('install', '-g', str(p.apk), timeout=180)
    check('the app installs', 'Success' in r.stdout, r.stdout + r.stderr)
    p.launch()
    if not check('the app starts', p.attach(60), shell('logcat -d -t 200 | grep -iE "chimera|AndroidRuntime|GoLog|DEBUG"')[-1500:]):
        return
    seen = wait(lambda: (lambda t: t if {'CHIMERA', 'Connect', 'Disconnected'} <= {x[0].strip() for x in t} else None)(p.screen()), 40, 1)
    check('the page is really on the screen', seen, [x[0] for x in (seen or p.screen())][:14])
    if not seen:
        print(shell('logcat -d | grep -E "CONSOLE|chromium" | tail -20'))
    p.shot('1-first-start')
    code, body = p.api('/api/servers', {'version': 1, 'selected': 0, 'profiles': [{'name': 'Main', 'config': p.profile}]}, 'PUT')
    mode = shell(f'stat -c %a:%U /data/data/{APP}/files/Chimera/servers.dat').strip()
    check('the server is saved, for the app only', code == 200 and mode.startswith('600:u0_a'), [code, mode])
    shell(f'am force-stop {APP}')
    p.launch()
    p.attach(60)
    check('the saved server is there after a restart', p.find('.*Main', 30), [x[0] for x in p.screen()][:9])
    p.noise()

    # ON as a person: the button, then Android's question.
    begin = time.monotonic()
    p.tap('Connect')
    asked = p.find('OK|Allow', 20)
    p.shot('2-question')
    p.tap('OK|Allow')
    check('Android asks once, and ON works', asked and wait(p.at, 40, .3), [x[0] for x in p.screen()][:12] if not asked else f'{time.monotonic() - begin:.1f} s')
    since = time.time()
    s = wait(lambda: (lambda x: x if (x.get('autopilot') or {}).get('healthy') else None)(p.status()), 30) or p.status()
    if not check('status: connected, kill switch, VPN DNS, IPv6', s.get('connected') and s.get('kill_switch') and s.get('vpn_dns_configured') and s.get('ipv6') == 'tunnel', {k: s.get(k) for k in ('connected', 'kill_switch', 'vpn_dns_configured', 'ipv6', 'interface', 'last_error')}):
        print(p.logs()[-5000:], shell('logcat -d | grep -iE "chimera|GoLog|vpn" | grep -v uiautomator')[-4000:], sep='\n')
        return
    if not (s.get('autopilot') or {}).get('healthy'):
        uid = shell(f'stat -c %u /data/data/{APP}').strip()
        print('uid', uid, shell(f'ip rule; ip addr show tun0; for t in $(ip rule | grep -o "lookup [a-z0-9]*" | sort -u | cut -d" " -f2); do echo "== $t"; ip route show table $t; done; ip route get 10.203.71.1; ip route get 10.203.71.1 uid {uid}; su {uid} {FETCH} 3 http://{e.WEB}/; ss -unap; dumpsys connectivity | grep -i -A8 "vpn"')[:9000], p.logs()[-3000:], sep='\n')
    check('the page says so', p.find('Disconnect', 15) and p.find('Connected', 5), [x[0] for x in p.screen()][:12])
    p.shot('3-on')
    check('the notification says so', wait(lambda: 'Connected' in note(p), 10))
    check('website over IPv6 sees the VPN server', wait(lambda: p.at(e6.SERVER6, e6.WEB6), 15), p.fetch(e6.WEB6))
    names = p.names()
    check('names are asked through the VPN only', names[0] and set(names[1]) == {e.SERVER}, names)
    if part == 'always-on':
        return always_on(p)
    if part == 'scan':
        return scan_with_camera(p)
    p.blob('direct UDP')
    check('post-quantum key renewal', wait(lambda: p.status().get('pq_renewals', 0) >= 1, 75))
    p.leaked('open network', since)

    since = time.time()
    udp, tcp = 'iifname "client" meta l4proto udp drop', 'iifname "client" meta l4proto tcp drop'
    for name, rung, rules in (('UDP is blocked', 'tls', [udp]), ('only UDP 443 is open', 'http3', [tcp, 'iifname "client" udp dport != 443 drop']), ('only UDP 8443 is open', 'quic', [tcp, 'iifname "client" udp dport != 8443 drop'])):
        begin = time.monotonic()
        lab.censor(*rules)
        time.sleep(3)
        ok = wait(lambda: p.at() and p.transport() == (rung, True), 60)
        check(f'{name}: moves to {rung}', ok, f'{time.monotonic() - begin:.1f} s, {p.transport()}')
        if rung == 'tls':
            p.blob('TLS')
    lab.censor()
    p.leaked('moving between transports', since)

    # Wi-Fi off: the phone goes on over its mobile network, and back.
    since = time.time()
    for name, command in (('Wi-Fi off, mobile network', 'svc wifi disable'), ('back to Wi-Fi', 'svc wifi enable')):
        shell(command)
        time.sleep(4)
        begin = time.monotonic()
        if not check(f'{name}: working again', wait(p.at, 60, .5), f'{time.monotonic() - begin:.1f} s'):
            p.look()
    shell('svc wifi disable; svc data disable')
    time.sleep(6)
    check('no network at all: nothing opens, the app stays on', not p.at() and p.status().get('active'), p.transport())
    shell('svc data enable; svc wifi enable')
    begin = time.monotonic()
    check('the network returns: working again', wait(p.at, 90, .5), f'{time.monotonic() - begin:.1f} s')
    p.leaked('changing networks', since)

    (p.evidence / 'app-log-1.txt').write_text(p.logs())
    p.tap('Disconnect')
    check('OFF: normal internet returns', wait(lambda: p.at(HOME), 15), p.fetch())
    check('OFF: no VPN is left', wait(lambda: 'tun' not in shell('ip -o addr') and 'TunnelService' not in shell(f'dumpsys activity services {APP}'), 20), shell(f'ip -o addr; dumpsys activity services {APP}')[:900])
    check('OFF: names as before', p.names()[1] and e.SERVER not in p.names()[1], p.names())
    slow = []
    for _ in range(8):
        begin = time.monotonic()
        code, body = p.on()
        up = code == 200 and wait(p.at, 20, .2)
        slow.append(round(time.monotonic() - begin, 1) if up else body or 'no traffic')
        p.api('/api/disconnect', {})
        if not wait(lambda: p.at(HOME), 12, .3):
            slow.append('OFF failed')
    check('ON and OFF, eight times', all(isinstance(x, float) for x in slow), slow)
    # Without a pause the new tunnel can get the name of the old one.
    for _ in range(4):
        p.on()
        p.api('/api/disconnect', {})
    code, body = p.on()
    check('ON right after OFF: the app itself uses the new tunnel too', wait(lambda: p.at() and p.status().get('pq_renewals', 0) >= 1, 75, 1), p.status().get('pq_renewals'))
    p.api('/api/disconnect', {})
    wait(lambda: p.at(HOME), 12, .3)

    # Another server takes over.
    code, body = p.api('/api/servers', {'version': 1, 'selected': 0, 'profiles': [{'name': 'Main', 'config': p.profile}, {'name': 'Spare', 'config': p.spare}]}, 'PUT')
    p.api('/api/settings', {'backup': True})
    p.on()
    wait(p.at, 30)
    time.sleep(3)
    since, begin = time.time(), time.monotonic()
    lab.stop('srv')
    check('the server is off: the spare one takes over', wait(lambda: p.at(BACKUP), 120), f'{time.monotonic() - begin:.1f} s {p.status().get("backup")}')
    p.leaked('changing servers', since)
    lab.start('srv')
    p.api('/api/settings', {'backup': False})
    p.api('/api/disconnect', {})
    check('OFF after changing servers', wait(lambda: p.at(HOME), 15), p.fetch())

    # Two servers in a row.
    p.api('/api/settings', {'second_server': 'Spare'})
    begin = time.monotonic()
    code, body = p.on()
    check('two servers in a row: ON, websites see the second', code == 200 and wait(lambda: p.at(BACKUP), 40, .3), body if code != 200 else f'{time.monotonic() - begin:.1f} s')
    since = time.time()
    p.blob('two servers in a row')
    check('two servers in a row: keys renewed with both', wait(lambda: p.status().get('continuous_pq') == 'active', 75, 1), {k: p.status().get(k) for k in ('continuous_pq', 'second_server', 'second_server_name')})
    p.leaked('two servers in a row', since)
    past = [l for l in p.pcap.read_text(errors='replace').splitlines() if re.match(r'\d+\.\d+ ', l) and float(l.split()[0]) >= since and f'> {BACKUP}.' in l]
    check('two servers in a row: nothing goes to the second server directly', not past, past[:2])
    p.api('/api/disconnect', {})
    p.api('/api/settings', {'second_server': ''})
    check('OFF after two servers in a row', wait(lambda: p.at(HOME), 15), p.fetch())

    # QR codes: from the page's picture, through the reader of the app, back.
    for config in (p.profile, p.spare):
        code, body = p.api('/api/qr', {'config': config})
        read = p.scan(body['codes'], body['count']) if code == 200 else []
        code, body = p.api('/api/qr', {'codes': read})
        check('a profile survives the QR codes', code == 200 and body.get('config') == config, f'{len(read)} codes, {p.unread} pictures without a result; {str(body)[:200] if code != 200 else ""}')
    no_crash(p)


def scan_with_camera(p):
    """The phone's camera films the page of a computer that shows a profile."""
    code, body = p.api('/api/qr', {'config': p.spare})
    # The emulated phone turns the picture, enlarges it and shows a part that is
    # off centre, so the code moves about, as a hand would move the phone.
    W, H, places = 640, 480, ((0, 0), (185, 0), (-185, 0), (0, 105), (0, -105))

    def film(c, dx, dy):
        n = c['size'] + 8
        scale = 260 // n
        x0, y0 = (W - n * scale) // 2 + dx, (H - n * scale) // 2 + dy
        img = bytearray(b'\x50' * (W * H))
        for y in range(y0, y0 + n * scale):
            img[y * W + x0:y * W + x0 + n * scale] = b'\xe6' * (n * scale)
        for x, y, w in re.findall(r'M(\d+) (\d+)h(\d+)', c['path']):
            for row in range(y0 + (int(y) + 4) * scale, y0 + (int(y) + 5) * scale):
                a = row * W + x0 + (int(x) + 4) * scale
                img[a:a + int(w) * scale] = b'\x1e' * (int(w) * scale)
        return img

    def show():
        for i in range(10000):
            p.play(film(body['codes'][i % len(body['codes'])], *places[i // body['count'] % len(places)]))
            time.sleep(.6)
    threading.Thread(target=show, daemon=True).start()
    p.api('/api/disconnect', {})
    opened = False
    for _ in range(4):
        p.tap('Servers', 5)
        if p.tap('Scan QR code', 5):
            # The reader can be done before the test has read the screen once.
            opened = p.find('Point the camera.*|Read .*|Server added.*', 12)
            if opened:
                break
            shell('input keyevent BACK')
        shell('input swipe 500 1500 500 900 200')
    begin = time.monotonic()
    check('the camera opens', opened, [x[0] for x in p.screen()][:12])
    p.shot('5-scan')
    back = wait(lambda: not p.find('Point the camera.*|Read .*', 1), 240, 1)
    check('all codes are read through the camera', back, f'{time.monotonic() - begin:.0f} s, {[x[0] for x in p.screen()][:12]}, {(p.evidence / "film.log").read_text()[:300]}')
    p.shot('6-scanned')
    if not back:
        print(p.drawn())
    saved = wait(lambda: (lambda b: b if isinstance(b, dict) and len(b.get('profiles') or []) == 2 else None)(p.api('/api/servers')[1]), 15) or {}
    got = [x.get('config', '').strip() for x in saved.get('profiles', [])]
    check('the scanned server is saved, exactly', p.spare.strip() in got, [x.get('name') for x in saved.get('profiles', [])])
    p.tap('Home')
    p.tap('Connect')
    check('ON with the scanned server', wait(lambda: p.at(BACKUP), 40, .5), p.fetch())
    p.api('/api/disconnect', {})
    no_crash(p)


def note(p):
    return shell('dumpsys notification --noredact | grep -A 40 "pkg=dev.chimera.app"')


def always_on(p):
    # Android takes the memory of the page back: the VPN has to go on.
    pid = shell(f'pidof {APP}').strip()
    shell('kill -9 $(ps -A -o PID,NAME | grep sandboxed_process | sed "s/^ *//" | cut -d" " -f1)')
    time.sleep(3)
    check('Android ends the page: the VPN goes on', p.at() and shell(f'pidof {APP}').strip() == pid, [pid, shell(f'pidof {APP}').strip(), p.fetch()])
    p.launch()
    check('Android ends the page: it opens again', p.find('Disconnect', 30), [x[0] for x in p.screen()][:12])

    # Android's own always-on VPN, with "block connections without VPN".
    shell(f'settings put secure always_on_vpn_app {APP}; settings put secure always_on_vpn_lockdown 1')
    time.sleep(8)  # Android writes its settings to the disk a little later
    shell('sync')
    since = time.time() + 40
    for _ in range(3):
        adb('reboot')
        time.sleep(20)
        started = p.booted(300)
        if wait(lambda: 'default' in shell('ip route show table wlan0; ip route show table eth0'), 60):
            break
        log('the emulated phone came back without a network; restarting it')
    check('the phone starts again', started)
    print(shell(f'settings get secure always_on_vpn_app; settings get secure always_on_vpn_lockdown; uptime; pidof {APP}; ip rule; logcat -d | grep -E " Vpn |TunnelService|VpnManager" | tail -30')[-6000:])
    check('always-on: the VPN comes on by itself', wait(p.at, 120, 1), [p.fetch(), shell('logcat -d | grep -iE "chimera|vpn" | tail -20')[-1500:]] if not p.at() else '')
    p.noise()
    since = time.time()
    for what in ('the app', 'the app again'):
        pid = shell(f'pidof {APP}').strip()
        shell(f'kill -9 {pid}')
        check(f'Android ends {what}: nothing opens meanwhile', p.fetch(seconds=2) != HOME)
        begin = time.monotonic()
        check(f'Android ends {what}: the VPN comes back', wait(p.at, 90, .3), f'{time.monotonic() - begin:.1f} s')
        check(f'Android ends {what}: the notification says connected', wait(lambda: 'Connected' in note(p), 10), note(p)[-300:])
        time.sleep(5)
    # Android answers names itself, and does not hold itself to the block.
    p.leaked('always-on and a crash', since, names=False)
    if p.fetch() != e.SERVER:
        print(p.why, shell('ip rule; settings list secure | grep vpn; logcat -d | grep -E " Vpn |TunnelService|VpnManager|Chimera|ActivityManager.*dev.chimera|dev.chimera.*died" | tail -40')[-8000:])
    p.launch()
    p.attach(30)
    p.find('Disconnect', 15)
    p.tap('Settings')
    check('the page knows about always-on', p.find('Android blocks the internet whenever.*', 15), [x[0] for x in p.screen()][:12])
    p.shot('4-settings')
    for _ in range(3):
        shell('input swipe 500 1700 500 400 200')
    p.tap('Home')
    check('OFF by hand while always-on', p.tap('Disconnect') and p.find('Connect', 15), [x[0] for x in p.screen()][:12])
    check('OFF with "block connections": the internet stays blocked', not wait(p.fetch, 10, 1), p.fetch())
    shell('settings delete secure always_on_vpn_app; settings put secure always_on_vpn_lockdown 0')
    no_crash(p)


def no_crash(p):
    crashes = shell('logcat -d -b crash | grep -A 12 "dev.chimera.app"')
    check('the app never crashed by itself', 'dev.chimera.app' not in crashes, crashes[-1500:])


def scan(self, codes, count):
    """Draws the codes as the page does and reads them with the app's class."""
    work = Path('/tmp/chimera-qr')
    (work / 'dev/chimera/app').mkdir(parents=True, exist_ok=True)
    out = [''] * count
    root = Path(__file__).resolve().parents[2]
    (work / 'Run.java').write_text('package dev.chimera.app;\npublic class Run { public static void main(String[] a) throws Exception { for (int i = 0; i + 2 < a.length; i += 3) System.out.println(Qr.read(java.nio.file.Files.readAllBytes(java.nio.file.Path.of(a[i])), Integer.parseInt(a[i + 1]), Integer.parseInt(a[i + 2]))); } }')
    if not (work / 'zxing.jar').exists():
        e.run('curl', '-fsSL', '-o', str(work / 'zxing.jar'), 'https://repo1.maven.org/maven2/com/google/zxing/core/3.5.3/core-3.5.3.jar')
    e.run('javac', '-cp', str(work / 'zxing.jar'), '-d', str(work), str(root / 'deploy/android/src/dev/chimera/app/Qr.java'), str(work / 'Run.java'))
    for i, c in enumerate(codes * 3):
        n, size = i % count, c['size'] + 8
        if out[n]:
            continue
        # The phone, held a little nearer, farther and not quite straight.
        scale, lean = ((6, 0), (5, 30), (7, -40), (4, 20))[i // count % 4]
        side = size * scale
        img = bytearray(b'\xdc' * (side * side))
        for x, y, w in re.findall(r'M(\d+) (\d+)h(\d+)', c['path']):
            for row in range((int(y) + 4) * scale, (int(y) + 5) * scale):
                a = row * side + (int(x) + 4) * scale
                img[a:a + int(w) * scale] = b'\x28' * (int(w) * scale)
        if lean:
            img = b''.join((b'\xdc' * side + img[row * side:(row + 1) * side] + b'\xdc' * side)[side + int(row / lean):][:side] for row in range(side))
        # Room for the colour planes that a camera sends along.
        (work / f'{n}.yuv').write_bytes(bytes(img) + b'\x80' * (side * side // 2))
        found = e.run('java', '-cp', f'{work}:{work}/zxing.jar', 'dev.chimera.app.Run', str(work / f'{n}.yuv'), str(side), str(side)).stdout.strip()
        if found == 'null':
            self.unread += 1
        else:
            out[n] = found
    return out


Phone.scan = scan


def main():
    package, apk, fetcher, evidence = (Path(a).resolve() for a in sys.argv[1:5])
    part = sys.argv[5] if len(sys.argv) > 5 else 'use'
    evidence.mkdir(parents=True, exist_ok=True)
    phone = Phone(apk, fetcher, evidence)
    try:
        scenario(phone, package, part)
    except Exception as err:
        check('the test itself ran to the end', False, repr(err))
    finally:
        failed = [r for r in results if not r['passed']]
        if failed:
            try:
                phone.shot('failed')
                print('---- app log', phone.logs()[-7000:], '---- phone log', shell('logcat -d -t 1500 | grep -iE "chimera|AndroidRuntime|GoLog| vpn"')[-5000:], '---- servers', lab.OUT.joinpath('srv.log').read_text()[-1500:], sep='\n')
            except Exception as err:
                print(repr(err))
        (evidence / 'logcat.txt').write_text(shell('logcat -d'))
        for q in reversed(procs):
            q.kill()
        subprocess.run(['pkill', '-f', 'qemu-system'], check=False)
        (evidence / 'results.json').write_text(json.dumps(results, indent=1))
        subprocess.run(['chmod', '-R', 'a+rX', str(evidence)], check=False)
    print(f'{len(results) - len(failed)}/{len(results)} checks passed', flush=True)
    sys.exit(bool(failed) or not results)


if __name__ == '__main__':
    main()
