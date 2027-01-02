#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Two servers in a row, end to end, on one Linux host (root, TUN, nftables).

    sudo python3 -B tools/ci/e2e_second_linux.py SERVER_PACKAGE_DIR APP_PACKAGE_DIR EVIDENCE_DIR

The lab of e2e_backup_linux.py. The client's line may show packets to the first
server only: one that goes to the second directly counts as a leak. Inside the
first server, a capture shows what it can see of the traffic it passes on.
"""
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).parent))
import e2e_backup_linux as b  # noqa: E402

e = b.e
run, check, wait, BACKUP = b.run, b.check, b.wait, b.BACKUP

# Writes each address that packets from the devices go to, once.
SEEN = r'''
import socket, sys
s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3)); s.bind(('chimera0', 0))
seen = set(); out = open(sys.argv[1], 'w', buffering=1)
while True:
    p, a = s.recvfrom(64)
    if a[2] == 4: continue
    k = '%s > %s' % (socket.inet_ntoa(p[12:16]), socket.inet_ntoa(p[16:20])) if p[0] >> 4 == 4 else 'ipv6'
    if k not in seen: seen.add(k); out.write(k + '\n')
'''


class Lab(b.Lab):
    servers6 = ()

    def choose(self, name):
        return self.api('/api/settings', {'second_server': name})


def scenario(lab):
    lab.network()
    lab.install_server()
    check('both servers start', lab.start_server() and lab.install_backup())
    lab.start_app()
    lab.profile = lab.profile.strip()
    lab.save(('Main', lab.profile), ('Exit', lab.backup_profile))

    code, view = lab.choose('Exit')
    check('the choice is kept', code == 200 and view.get('second_server') == 'Exit', view)
    seen = lab.work / 'seen-by-first'
    lab.spawn('first-server-view', lab.inside('srv', sys.executable, '-c', SEEN, str(seen)))
    since = time.time()
    begin = time.monotonic()
    code, body = lab.connect()
    ok = code == 200 and wait(lambda: lab.at(BACKUP), 20, .2)
    check('ON: websites see the second server', ok, f'{time.monotonic() - begin:.1f} s' if code == 200 else body)
    s = wait(lambda: (lambda s: s if s.get('second_server') == 'connected' and s.get('connected') else None)(lab.status()), 10, .3) or lab.status()
    check('the app names it', s.get('second_server') == 'connected' and s.get('second_server_name') == 'Exit' and s.get('connected'), {k: s.get(k) for k in ('second_server', 'second_server_name', 'connection_state')})
    check('kill switch, routes and DNS are up', all(s.get(k) for k in ('kill_switch', 'full_tunnel', 'vpn_dns_configured')))
    r = lab.fetch(f'/blob/{e.BLOB}', timeout=60)
    check('20 MiB download is complete', r and int(r[0]) == e.BLOB, f'{e.BLOB * 8 / 1e6 / max(float(r[1]), .01):.0f} Mbit/s' if r else 'failed')
    s = wait(lambda: (lambda s: s if s.get('continuous_pq') == 'active' and s.get('internet') == 'ok' else None)(lab.status()), 90, 1)
    check('post-quantum keys for both servers, internet found', s, {k: lab.status().get(k) for k in ('continuous_pq', 'pq_renewals', 'internet')})
    lab.api('/api/speed', {})
    result = wait(lambda: (lambda r: r if not r.get('running') else None)(lab.api('/api/speed')[1]), 60, .5) or {}
    check('the speed test measures the way to the second server', result.get('download', 0) > 1 and not result.get('error'), result)
    places = set(seen.read_text().split('\n')) - {''}
    strange = [p for p in places if p.split(' > ')[-1] not in (BACKUP, '10.203.71.1')]
    check('the first server sees no website, only the second server', any(BACKUP in p for p in places) and not strange, sorted(places))

    # Autopilot still finds another way to the first server.
    # Only the client's network does this: the servers reach each other.
    lab.censor(f'ip saddr {e.CLIENT} ip protocol udp drop')
    begin = time.monotonic()
    check('UDP is blocked: goes on over TLS', wait(lambda: lab.at(BACKUP, 2) and lab.transport()[0] == 'tls', 60, .3), f'{lab.transport()} after {time.monotonic() - begin:.1f} s')
    lab.censor()
    lab.move('cafe')
    check('another network', wait(lambda: lab.at(BACKUP, 2), 40, .3), lab.transport())
    lab.move('home')
    check('and back', wait(lambda: lab.at(BACKUP, 2), 40, .3), lab.transport())
    leaks = lab.leaks(since)
    check('nothing went past the first server', not leaks, leaks[:3])

    # The second server is off. No way around it, not even with backup on.
    lab.api('/api/settings', {'backup': True})
    since = time.time()
    noise = lab.spawn('noise', lab.inside('cli', sys.executable, '-c', b.NOISE))
    lab.srv2.kill()
    run('pkill', '-f', str(lab.work / 'backup-root'), ok=False)
    time.sleep(75)
    s = lab.status()
    check('the second server is off: no connection past it', not lab.at(BACKUP) and not lab.at(e.SERVER) and not s.get('backup'), s.get('connection_state'))
    leaks = lab.leaks(since)
    check('and nothing leaks', not leaks, leaks[:3])
    noise.kill()
    code, body = lab.api('/api/disconnect', {})
    check('OFF gives the internet back', code == 200 and wait(lambda: lab.at(e.CLIENT), 10, .3) and 'chimera' not in lab.table(), lab.table())
    code, _ = lab.connect()
    s = wait(lambda: (lambda s: s if s.get('connection_state') == 'second_server_silent' else None)(lab.status()), 30, .5)
    check('ON with a second server that is off says so', s and not s.get('connected'), lab.status().get('connection_state'))
    lab.api('/api/disconnect', {})

    # A choice that cannot be kept is an error, never one server fewer.
    lab.save(('Main', lab.profile))
    code, body = lab.connect()
    check('the second server was removed: no connection', code == 400 and lab.at(e.CLIENT), body)
    lab.save(('Main', lab.profile), ('Exit', lab.profile))
    code, body = lab.connect()
    check('twice the same server: no connection', code == 400, body)
    lab.choose('')
    code, _ = lab.connect()
    check('None: one server again', code == 200 and wait(lambda: lab.at(e.SERVER), 20, .3) and not lab.status().get('second_server'))
    packets, lost = lab.capture_stats()
    check('the capture saw every packet', packets > 100 and lost == 0, f'{packets} seen, {lost} lost')


if __name__ == '__main__':
    e.Lab, e.scenario = Lab, scenario
    sys.exit(e.main())
