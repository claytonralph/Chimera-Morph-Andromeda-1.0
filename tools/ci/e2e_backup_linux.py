#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Backup servers, end to end, on one Linux host (root, TUN, nftables).

    sudo python3 -B tools/ci/e2e_backup_linux.py SERVER_PACKAGE_DIR APP_PACKAGE_DIR EVIDENCE_DIR

The lab of e2e_linux.py with a second, independent VPN server at 198.51.101.10.
The first one is switched off or cut off while a program keeps sending outside
packets, and the capture on the client's link shows whether any of them leaves.
"""
import os
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).parent))
import e2e_linux as e  # noqa: E402

BACKUP = '198.51.101.10'
e.NS['srv2'] = f'{e.PREFIX}-srv2'
run, check, wait = e.run, e.check, e.wait

# Tries to reach the outside all the time, as programs on a computer do.
NOISE = r'''
import socket, time
while True:
    for a in ('52.0.0.80', '9.9.9.9'):
        for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
            s = socket.socket(socket.AF_INET, kind); s.setblocking(False)
            try: s.connect((a, 443)); s.send(b'x')
            except OSError: pass
            s.close()
    time.sleep(.02)
'''


class Lab(e.Lab):
    servers6 = (BACKUP,)  # further addresses that the capture lets pass

    def network6(self):
        ns = e.NS['srv2']
        run('ip', '-n', e.NS['isp'], 'link', 'add', 'server2', 'type', 'veth', 'peer', 'name', 'eth0', 'netns', ns)
        run('ip', '-n', e.NS['isp'], 'addr', 'add', '198.51.101.1/24', 'dev', 'server2')
        run('ip', '-n', e.NS['isp'], 'link', 'set', 'server2', 'up')
        run('ip', '-n', ns, 'addr', 'add', BACKUP + '/24', 'dev', 'eth0')
        run('ip', '-n', ns, 'link', 'set', 'eth0', 'up')
        run('ip', '-n', ns, 'route', 'add', 'default', 'via', '198.51.101.1', 'dev', 'eth0')

    def install_backup(self):
        root = self.work / 'backup-root'
        root.mkdir()
        env = {**os.environ, 'CHIMERA_ROOT': str(root), **dict(v.split('=', 1) for v in e.SETUP), 'CHIMERA_PUBLIC_IPV4': BACKUP}
        run('bash', str(self.server_pkg / 'chimera-setup.sh'), env=env)
        self.backup_profile = (root / 'etc/chimera/clients/client1.conf').read_text()
        inside = ['ip', 'netns', 'exec', e.NS['srv2']]
        run(*inside, 'nft', '-f', str(root / 'etc/chimera/firewall.nft'))
        run(*inside, 'bash', str(root / 'etc/chimera/firewall.sh'), 'up')
        # Its own mounts: both servers keep state under /run.
        script = f'mount --make-rprivate /; mount -t tmpfs tmpfs /run; at="$(readlink -m /etc/resolv.conf)"; mkdir -p "$(dirname "$at")"; touch "$at"; mount --bind {self.work}/srv.resolv.conf "$at"; exec {root}/usr/local/sbin/chimera-server --config {root}/etc/chimera/server.conf --interface chimera0 --gateway eth0 --endurance-probe'
        self.srv2 = self.spawn('backup-server', [*inside, 'unshare', '-m', 'bash', '-c', script])
        up = wait(lambda: 'inet 10.203.71.1' in run('ip', '-n', e.NS['srv2'], 'addr', ok=False).stdout, 20, .3)
        time.sleep(2)
        return bool(up) and self.srv2.poll() is None

    def save(self, *servers):
        return self.api('/api/servers', {'version': 1, 'selected': 0, 'profiles': [{'name': n, 'config': c.strip()} for n, c in servers]}, method='PUT')[0]

    def at(self, server, timeout=2):
        r = self.fetch('/', timeout=timeout)
        return r is not None and r[0] == server

    def backup(self):
        return self.status().get('backup') or {}

    def table(self):
        return run(*self.inside('cli', 'nft', 'list', 'tables'), ok=False).stdout

    def app_log(self):
        return '\n'.join(self.api('/api/logs')[1]['lines'])


def scenario(lab):
    lab.network()
    lab.install_server()
    check('both servers start', lab.start_server() and lab.install_backup())
    lab.start_app()
    lab.profile = lab.profile.strip()
    check('two servers are saved', lab.save(('Main', lab.profile), ('Spare', lab.backup_profile)) == 200)
    code, body = lab.connect()
    check('ON with the first server', code == 200 and wait(lambda: lab.at(e.SERVER), 20, .3), body if code != 200 else '')

    # Switched off: stays with its server, and keeps the kill switch.
    p = lab.spawn('noise', lab.inside('cli', sys.executable, '-c', NOISE))
    lab.stop(lab.srv)
    time.sleep(50)
    check('without the setting it stays', not lab.backup() and not lab.at(BACKUP))
    since = time.time()

    code, view = lab.api('/api/settings', {'backup': True})
    check('the setting is kept', code == 200 and view.get('backup') is True, view)
    begin = time.monotonic()
    seen = []

    def there():
        s = lab.status()
        if s.get('connection_state') == 'switching_server' or (s.get('backup') or {}).get('switching'):
            seen.append(s)
        return lab.at(BACKUP, 1)
    ok = wait(there, 60, .1)
    check('a server that is off: the backup takes over', ok, f'{time.monotonic() - begin:.1f} s after switching it on')
    check('the app says which server it uses, and why', lab.backup().get('server') == 'Spare' and lab.backup().get('instead_of') == 'Main', lab.backup())
    leaks = lab.leaks(since)
    check('nothing left outside the VPN during the move', not leaks, leaks[:3])
    check('kill switch, routes and DNS are up for the backup', all(lab.status().get(k) for k in ('kill_switch', 'full_tunnel', 'vpn_dns_configured')))

    # The backup fails as well, and the first one is back.
    check('the first server starts again', lab.start_server())
    time.sleep(35)
    check('it stays with a backup that works', lab.at(BACKUP))
    since = time.time()
    lab.censor(f'ip daddr {BACKUP} drop')
    begin = time.monotonic()
    check('the backup is cut off: back to the first server', wait(lambda: lab.at(e.SERVER, 1), 90, .3), f'{time.monotonic() - begin:.1f} s')
    check('it is not called a backup any more', wait(lambda: not lab.backup(), 5, .3), lab.backup())
    leaks = lab.leaks(since)
    check('nothing left outside the VPN on the way back', not leaks, leaks[:3])

    # No server at all.
    since = time.time()
    lab.censor(f'ip daddr {{ {e.SERVER}, {e.SERVER2}, {BACKUP} }} drop')
    time.sleep(100)
    moves = lab.app_log().count('Moving to')
    check('no server answers: it goes on trying', moves >= 2, f'{moves} moves so far')
    leaks = lab.leaks(since)
    check('nothing leaves meanwhile', not leaks, leaks[:3])
    lab.censor()
    check('it is back when a server is', wait(lambda: lab.at(e.SERVER, 1) or lab.at(BACKUP, 1), 60, .3), lab.backup())

    # Without a network, moving makes no sense.
    moves = {l for l in lab.app_log().split('\n') if 'Moving to' in l}  # the log forgets its oldest lines
    run('ip', '-n', e.NS['cli'], 'link', 'set', 'eth0', 'down')
    time.sleep(50)
    check('without a network it stays where it is', not {l for l in lab.app_log().split('\n') if 'Moving to' in l} - moves)
    run('ip', '-n', e.NS['cli'], 'link', 'set', 'eth0', 'up')
    run('ip', '-n', e.NS['cli'], 'route', 'replace', 'default', 'via', '192.168.50.1', 'dev', 'eth0')
    check('and works when the network is back', wait(lambda: lab.at(e.SERVER, 1) or lab.at(BACKUP, 1), 60, .3), lab.transport())

    # OFF in the middle of a move.
    lab.censor(f'ip daddr {{ {e.SERVER}, {e.SERVER2}, {BACKUP} }} drop')
    p.kill()
    moves = lab.app_log().count('Moving to')
    wait(lambda: lab.app_log().count('Moving to') > moves, 90, .05)
    code, body = lab.api('/api/disconnect', {})
    lab.censor()
    check('OFF during a move', code == 200 and body.get('active') is False, body if code != 200 else body.get('connection_state'))
    check('OFF gives the internet back', wait(lambda: lab.at(e.CLIENT), 10, .3) and 'chimera' not in lab.table(), lab.table())
    time.sleep(40)
    check('and it stays off', lab.status().get('active') is False and lab.at(e.CLIENT))

    # A crash in the middle of a move must not open the internet.
    lab.censor(f'ip daddr {{ {e.SERVER}, {e.SERVER2} }} drop')
    lab.connect()
    since = time.time()
    p = lab.spawn('noise', lab.inside('cli', sys.executable, '-c', NOISE))
    before = lab.app_log().count('Moving to')
    wait(lambda: lab.app_log().count('Moving to') > before, 90, .02)
    lab.app.kill()
    lab.app.wait()
    time.sleep(3)
    leaks = lab.leaks(since)
    check('the app dies during a move: still blocked', not leaks and 'chimera' in lab.table(), leaks[:3])
    p.kill()
    lab.start_app()
    check('restore gives the internet back', lab.api('/api/restore', {})[0] == 200 and wait(lambda: lab.at(e.CLIENT), 10, .3))
    seen_packets, lost = lab.capture_stats()
    check('the capture saw every packet', seen_packets > 100 and lost == 0, f'{seen_packets} seen, {lost} lost')


if __name__ == '__main__':
    e.Lab, e.scenario = Lab, scenario
    sys.exit(e.main())
