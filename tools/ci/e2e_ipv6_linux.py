#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""IPv6 through the VPN, and the VPN over IPv6 (root, TUN, nftables, IPv6).

    sudo python3 -B tools/ci/e2e_ipv6_linux.py SERVER_PACKAGE_DIR APP_PACKAGE_DIR EVIDENCE_DIR

The lab of e2e_linux.py, with IPv6 beside IPv4 everywhere. Every packet on the
client's physical link is captured here too: anything that is not for the VPN
server fails the run.
"""
import json
import os
from pathlib import Path
import sys
import time

import e2e_linux as e
from e2e_linux import CLIENT, NS, SERVER, SERVER2, check, log, run, wait

CLIENT6, SERVER6, WEB6 = '2a00:1:50::2', '2a00:1:10::10', '2a00:1:80::80'
WEB6_SERVICE = r'''
import http.server, socket, sys, threading
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = bytes(int(self.path[6:])) if self.path.startswith('/blob/') else self.client_address[0].encode()
        self.send_response(200); self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
class S(http.server.ThreadingHTTPServer): address_family = socket.AF_INET6
S((sys.argv[1], int(sys.argv[2])), H).serve_forever()
'''


class Lab6(e.Lab):
    servers6 = (SERVER6,)

    def network6(self):
        for name, addr, gw, port in (('cli', CLIENT6, '2a00:1:50::1', 'client'), ('srv', SERVER6, '2a00:1:10::1', 'server'), ('net', WEB6, '2a00:1:80::1', 'internet')):
            run('ip', '-n', NS['isp'], 'addr', 'add', gw + '/64', 'dev', port, 'nodad')
            run('ip', '-n', NS[name], 'addr', 'add', addr + '/64', 'dev', 'eth0', 'nodad')
            run('ip', '-n', NS[name], 'route', 'add', 'default', 'via', gw, 'dev', 'eth0')
        self.sysctl('isp', 'net.ipv6.conf.all.forwarding', 1)
        # A server that learns its route from router advertisements.
        self.sysctl('srv', 'net.ipv6.conf.eth0.accept_ra', 1)
        self.spawn('internet6-service', ['ip', 'netns', 'exec', NS['net'], sys.executable, '-c', WEB6_SERVICE, WEB6, '80'])
        # Something on the server itself that devices must not reach.
        self.spawn('server6-service', ['ip', 'netns', 'exec', NS['srv'], sys.executable, '-c', WEB6_SERVICE, '::', '8000'])

    def sysctl(self, ns, name, value=None):
        if value is None:
            return run('ip', 'netns', 'exec', NS[ns], 'sysctl', '-n', name).stdout.strip()
        run('ip', 'netns', 'exec', NS[ns], 'sysctl', '-qw', f'{name}={value}')

    def six(self, timeout=5):
        r = self.fetch('/', host=WEB6, timeout=timeout)
        return r[0] if r else None

    def tunnelled6(self):
        return self.six(4) == SERVER6

    def lose_ipv4(self):
        run('ip', '-n', NS['cli'], '-4', 'addr', 'flush', 'dev', 'eth0')

    def lose_ipv6(self):
        run('ip', '-n', NS['cli'], '-6', 'addr', 'flush', 'dev', 'eth0', 'scope', 'global')

    def get_ipv4(self):
        run('ip', '-n', NS['cli'], 'addr', 'add', CLIENT + '/24', 'dev', 'eth0')
        run('ip', '-n', NS['cli'], 'route', 'add', 'default', 'via', '192.168.50.1', 'dev', 'eth0')

    def get_ipv6(self):
        run('ip', '-n', NS['cli'], 'addr', 'add', CLIENT6 + '/64', 'dev', 'eth0', 'nodad')
        run('ip', '-n', NS['cli'], '-6', 'route', 'replace', 'default', 'via', '2a00:1:50::1', 'dev', 'eth0')

    def off(self):
        code, body = self.api('/api/disconnect', {})
        if code != 200:
            check('OFF', False, body)
        self.forget()

    def both(self, seconds):
        """Seconds until websites open over IPv4 and IPv6 through the VPN."""
        t = time.monotonic()
        ok = wait(lambda: self.tunnelled() and self.tunnelled6(), seconds, .3)
        return ok, f'{time.monotonic() - t:.1f} s, {self.transport()[0]}, ready {self.ready()}'

    def no_leaks(self, name, since):
        leaked = self.leaks(since)
        check(f'{name}: nothing left the device outside the tunnel', not leaked, f'{len(leaked)} leaked {leaked[:3]}')


def scenario(lab):
    lab.network()
    check('baseline: website over IPv4 and IPv6 without the VPN', wait(lambda: lab.fetch() and lab.six() == CLIENT6, 15), lab.six())
    check('leak capture sees unprotected IPv6', [l for l in lab.leaks(0) if 'ipv6' in l])
    rules = [run(*lab.inside('cli', 'ip', f, 'rule')).stdout for f in ('-4', '-6')]
    lab.install_server()
    if not check('server starts with IPv6', lab.start_server() and '::/0' in lab.profile):
        return
    check('server forwards IPv6 and keeps listening to its router', wait(lambda: (lab.sysctl('srv', 'net.ipv6.conf.all.forwarding'), lab.sysctl('srv', 'net.ipv6.conf.eth0.accept_ra')) == ('1', '2'), 20))
    lab.start_app()
    since = time.time()
    code, body = lab.connect()
    if not check('app connects', code == 200, code if code == 200 else body):
        return
    ok, how = lab.both(40)
    check('IPv4 and IPv6 websites open through the VPN and see the server', ok, how)
    check('the app says that it carries IPv6', lab.status().get('ipv6') == 'tunnel', lab.status().get('ipv6'))
    check('direct UDP is used on an open network', wait(lambda: lab.transport() == ('direct', True), 20), lab.transport())
    r = lab.fetch(f'/blob/{e.BLOB}', host=WEB6, timeout=60)
    check('20 MiB over IPv6 is complete', r and int(r[0]) == e.BLOB, f'{e.BLOB * 8 / 1e6 / max(float(r[1]), .01):.0f} Mbit/s' if r else 'failed')
    reach = [a for a in (SERVER6, lab.profile.split('/24, ')[1].split('::')[0] + '::1') if lab.fetch('/', host=f'{a}', timeout=3) or run(*lab.inside('cli', sys.executable, '-c', f'import socket; socket.create_connection(("{a}", 8000), 3)'), ok=False).returncode == 0]
    check('devices cannot reach other services of the server over IPv6', not reach, reach)
    lab.no_leaks('open network', since)

    # One address family blocked after the other, while connected.
    time.sleep(12)
    pinger, path = lab.ping()
    time.sleep(2)
    v4 = [f'iifname "client" ip daddr {{ {SERVER}, {SERVER2} }} drop']
    v6 = [f'iifname "client" ip6 daddr {SERVER6} drop']
    udp = ['iifname "client" meta l4proto udp drop']
    for name, blocks, settle in (('all IPv4 to the server is blocked', v4, 25), ('all IPv6 to the server is blocked instead', v6, 25),
                                 ('IPv4 and all UDP are blocked', v4 + udp, 30)):
        cut = time.time()
        lab.censor(*blocks)
        time.sleep(settle)
        gap = lab.longest_gap(path, cut)
        check(f'{name}: working again within 8 s', gap <= 8 and lab.tunnelled() and lab.tunnelled6(), f'{gap:.1f} s, now on {lab.transport()[0]}, ready {lab.ready()}')
    pinger.kill()
    lab.save_logs('app-log-blocks')
    lab.no_leaks('while hopping between IPv4 and IPv6', since)

    # A network with IPv6 only, from the start and by moving there.
    lab.off()
    lab.censor()
    check('OFF: normal IPv6 networking returns', lab.six() == CLIENT6, lab.six())
    # One transport alone, over IPv6. Its packets are bigger there.
    tcp, other = 'iifname "client" meta l4proto tcp drop', 'iifname "client" udp dport'
    for rung, blocks in (('direct', [tcp, f'{other} {{ 443, 8443 }} drop']), ('quic', [tcp, f'{other} != 8443 drop']), ('http3', [tcp, f'{other} != 443 drop']), ('tls', udp)):
        lab.censor(*v4, *blocks)
        code, body = lab.connect()
        ok, how = lab.both(60)
        size = 2 << 20
        r = lab.fetch(f'/blob/{size}', host=WEB6, timeout=60) if ok else None
        check(f'only {rung} over IPv6 is open: connects, and a download is complete', code == 200 and lab.transport()[0] == rung and r and int(r[0]) == size, how if code == 200 else body)
        lab.off()
    lab.censor()
    lab.lose_ipv4()
    since = time.time()
    code, body = lab.connect()
    ok, how = lab.both(40)
    check('network with IPv6 only: connects, and IPv4 websites open too', code == 200 and ok, how if code == 200 else body)
    lab.get_ipv4()
    time.sleep(5)
    lab.lose_ipv6()
    ok, how = lab.both(40)
    check('moves from IPv6 only to IPv4 only while connected', ok, how)
    time.sleep(20)
    lab.get_ipv6()
    time.sleep(8)
    lab.lose_ipv4()
    ok, how = lab.both(40)
    check('and back to IPv6 only', ok, how)
    lab.get_ipv4()
    time.sleep(5)
    check('still works with both again', lab.both(30)[0])
    lab.no_leaks('changing networks', since)

    # Kill switch: server gone, app killed.
    since = time.time()
    check('server stops cleanly', lab.stop(lab.srv) == 0, lab.srv.returncode)
    check('server puts its IPv6 settings back', (lab.sysctl('srv', 'net.ipv6.conf.all.forwarding'), lab.sysctl('srv', 'net.ipv6.conf.eth0.accept_ra')) == ('0', '1'))
    check('server down: IPv6 is blocked', not any(lab.six(3) for _ in range(3)))
    lab.start_server()
    ok, how = lab.both(60)
    check('back by itself after the server returns', ok, how)
    run('pkill', '-KILL', '-f', str(lab.app_pkg / 'chimera') + ' --no-browser')
    lab.app.wait()
    check('app killed: IPv6 stays blocked', not any(lab.six(3) for _ in range(3)))
    lab.no_leaks('server down and app killed', since)
    p = run(*lab.inside('cli', str(lab.app_pkg / 'chimera'), 'recover'), ok=False)
    check('recover restores IPv4 and IPv6', p.returncode == 0 and lab.fetch() and lab.six() == CLIENT6, p.stdout[-200:] + p.stderr[-200:])
    check('recover leaves no routing rules', [run(*lab.inside('cli', 'ip', f, 'rule')).stdout for f in ('-4', '-6')] == rules)

    # A profile from before IPv6: it is blocked, not leaked.
    full = lab.profile
    lab.profile = '\n'.join(l.split(', ')[0] if l.startswith(('Address', 'AllowedIPs')) else l for l in full.splitlines()) + '\n'
    lab.start_app()
    since = time.time()
    code, body = lab.connect()
    check('profile without IPv6: connects', code == 200 and wait(lab.tunnelled, 40), code if code == 200 else body)
    check('profile without IPv6: IPv6 is blocked', not any(lab.six(3) for _ in range(3)) and lab.status().get('ipv6') == 'blocked', lab.status().get('ipv6'))
    lab.no_leaks('profile without IPv6', since)
    lab.off()
    lab.profile = full

    # A computer that has IPv6 turned off.
    for scope in ('all', 'default'):
        lab.sysctl('cli', f'net.ipv6.conf.{scope}.disable_ipv6', 1)
    code, body = lab.connect()
    check('computer without IPv6: connects and carries IPv4', code == 200 and wait(lab.tunnelled, 40) and lab.status().get('ipv6') == 'blocked', code if code == 200 else body)
    lab.off()
    lab.save_logs('app-log-final')
    check('app exits cleanly', lab.stop(lab.app) == 0, lab.app.returncode)
    left = [n for n, now, was in (('rules', run(*lab.inside('cli', 'ip', '-4', 'rule')).stdout, rules[0]), ('firewall', run(*lab.inside('cli', 'nft', 'list', 'ruleset')).stdout, '')) if now != was]
    check('nothing is left behind on the client', not left, left)
    check('server stops cleanly at the end', lab.stop(lab.srv) == 0, lab.srv.returncode)


def main():
    if len(sys.argv) != 4 or os.geteuid() != 0:
        raise SystemExit(__doc__)
    if not Path('/proc/net/if_inet6').exists():
        raise SystemExit('this machine has no IPv6')
    server_pkg, app_pkg, evidence = (Path(a).resolve() for a in sys.argv[1:])
    evidence.mkdir(parents=True, exist_ok=True)
    e.SETUP[1] = 'CHIMERA_PUBLIC_IPV6=' + SERVER6
    versions = [run(str(server_pkg / 'chimera-server'), 'version').stdout.strip(), run(str(app_pkg / 'chimera'), 'version').stdout.strip()]
    log(f'{versions} on {os.uname().machine} Linux {os.uname().release}')
    lab = Lab6(server_pkg, app_pkg, evidence)
    try:
        scenario(lab)
    except Exception as x:
        check('scenario completed', False, repr(x))
    finally:
        lab.cleanup()
    failed = [r for r in e.results if not r['passed']]
    for f in sorted(evidence.iterdir()) if failed else []:
        lines = [l for l in f.read_text(errors='replace').splitlines() if 'DEBUG' not in l and '#' not in l]
        print(f'---- {f.name} (end)', *lines[-25:], sep='\n', flush=True)
    (evidence / 'results.json').write_text(json.dumps({'versions': versions, 'machine': os.uname().machine, 'kernel': os.uname().release, 'results': e.results}, indent=1) + '\n')
    log(f'{len(e.results) - len(failed)} of {len(e.results)} checks passed')
    return 1 if failed or not e.results else 0


if __name__ == '__main__':
    sys.exit(main())
