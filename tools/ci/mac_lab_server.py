#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The internet for the Mac test: runs as root inside a small Linux machine.

The machine's only network card leads to the Mac. Behind it, in network
namespaces of their own, are a router, two VPN servers installed from the
server package, and the "internet": a website and a DNS server. Then it obeys
one JSON command per line on the second serial port, because the Mac's kill
switch must not have to let a control connection through.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import tty

sys.path.insert(0, str(Path(__file__).parent))
import e2e_linux as e  # noqa: E402
import e2e_ipv6_linux as e6  # noqa: E402
from e2e_backup_linux import BACKUP  # noqa: E402

ISP, WEB = 'isp', 'net'
SERVERS = {'srv': (e.SERVER, e6.SERVER6, '198.51.100.1', '2a00:1:10::1'), 'srv2': (BACKUP, '2a00:1:11::10', '198.51.101.1', '2a00:1:11::1')}
RUNNING = {}
OUT = Path('/lab')
CARD = 'eth0'  # the card that leads to the device under test


def ns(name, *cmd):
    return ['ip', 'netns', 'exec', name, *cmd]


def spawn(name, cmd):
    return subprocess.Popen(cmd, stdout=open(OUT / f'{name}.log', 'ab'), stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)


def link(name, addr, addr6, gw, gw6):
    e.run('ip', 'netns', 'add', name)
    e.run('ip', '-n', name, 'link', 'set', 'lo', 'up')
    e.run('ip', '-n', ISP, 'link', 'add', f'to-{name}', 'type', 'veth', 'peer', 'name', 'eth0', 'netns', name)
    for where, dev, a, a6 in ((ISP, f'to-{name}', gw, gw6), (name, 'eth0', addr, addr6)):
        e.run('ip', '-n', where, 'addr', 'add', a + '/24', 'dev', dev)
        e.run('ip', '-n', where, 'addr', 'add', a6 + '/64', 'dev', dev, 'nodad')
        e.run('ip', '-n', where, 'link', 'set', dev, 'up')
    e.run('ip', '-n', name, 'route', 'add', 'default', 'via', gw)
    e.run('ip', '-n', name, '-6', 'route', 'add', 'default', 'via', gw6)


def network():
    if CARD == 'eth0':  # a machine of its own; elsewhere the namespaces get theirs
        Path('/etc/resolv.conf').write_text(f'nameserver {e.WEB}\n')
    else:
        for name in SERVERS:
            d = Path('/etc/netns') / name
            d.mkdir(parents=True, exist_ok=True)
            (d / 'resolv.conf').write_text(f'nameserver {e.WEB}\n')
    e.run('ip', 'link', 'set', 'lo', 'up')
    e.run('ip', 'netns', 'add', ISP)
    e.run('ip', 'link', 'set', CARD, 'netns', ISP, 'name', 'client')
    for a in ('192.168.50.1/24', '192.168.60.1/24'):
        e.run('ip', '-n', ISP, 'addr', 'add', a, 'dev', 'client')
    e.run('ip', '-n', ISP, 'addr', 'add', '2a00:1:50::1/64', 'dev', 'client', 'nodad')
    e.run('ip', '-n', ISP, 'addr', 'add', 'fe80::1/64', 'dev', 'client', 'nodad')  # routers go by such an address
    for dev in ('lo', 'client'):
        e.run('ip', '-n', ISP, 'link', 'set', dev, 'up')
    e.run(*ns(ISP, 'sysctl', '-qw', 'net.ipv4.ip_forward=1', 'net.ipv6.conf.all.forwarding=1'))
    for name, a in SERVERS.items():
        link(name, *a)
    e.run('ip', '-n', 'srv', 'addr', 'add', e.SERVER2 + '/24', 'dev', 'eth0')
    link(WEB, e.WEB, e6.WEB6, '52.0.0.1', '2a00:1:80::1')
    e.run('ip', '-n', WEB, 'addr', 'add', '1.1.1.1/32', 'dev', 'lo')
    e.run('ip', '-n', ISP, 'route', 'add', '1.1.1.1/32', 'via', e.WEB)
    spawn('website', ns(WEB, sys.executable, '-c', e.WEB_SERVICE, str(OUT / 'internet.log')))
    spawn('website6', ns(WEB, sys.executable, '-c', e6.WEB6_SERVICE, e6.WEB6, '80'))


def install(name, package):
    addr, addr6, _, _ = SERVERS[name]
    root = OUT / name
    root.mkdir()
    env = {**os.environ, 'CHIMERA_ROOT': str(root), 'CHIMERA_PUBLIC_IPV4': addr, 'CHIMERA_PUBLIC_IPV6': addr6, 'CHIMERA_EGRESS': 'eth0', 'SYSTEMCTL': 'true'}
    more = ['--extra-addresses', e.SERVER2] if name == 'srv' else []
    e.run('bash', f'{package}/chimera-setup.sh', *more, env=env)
    e.run(*ns(name, 'nft', '-f', str(root / 'etc/chimera/firewall.nft')))
    e.run(*ns(name, 'bash', str(root / 'etc/chimera/firewall.sh'), 'up'))
    start(name)
    return (root / 'etc/chimera/clients/client1.conf').read_text()


def start(name):
    root = OUT / name
    # Its own mounts: both servers keep state under /run.
    script = f'mount --make-rprivate /; mount -t tmpfs tmpfs /run; mkdir -p /run/systemd/resolve; cp /etc/netns/{name}/resolv.conf /run/systemd/resolve/stub-resolv.conf 2>/dev/null; exec {root}/usr/local/sbin/chimera-server --config {root}/etc/chimera/server.conf --interface chimera0 --gateway eth0'
    # This machine is emulated and slow; the server gives up if its own checks
    # take too long, and systemd would start it again.
    for _ in range(4):
        RUNNING[name] = spawn(name, ns(name, 'unshare', '-m', 'bash', '-c', script))
        up = e.wait(lambda: 'inet 10.203.71.1' in e.run('ip', '-n', name, 'addr', ok=False).stdout, 60, .3)
        time.sleep(4)
        if up and RUNNING[name].poll() is None:
            return
        print(f'{name} did not stay up: {(OUT / f"{name}.log").read_text()[-1500:]}', flush=True)
        if RUNNING[name].poll() is None:
            stop(name)
    raise RuntimeError(f'{name} does not start')


def stop(name):
    RUNNING[name].terminate()
    RUNNING[name].wait(30)


def censor(*rules):
    e.run(*ns(ISP, 'nft', 'delete', 'table', 'inet', 'censor'), ok=False)
    if rules:
        body = 'table inet censor { chain forward {\ntype filter hook forward priority 0; policy accept;\n' + ''.join(r + '\n' for r in rules) + '}\n}\n'
        e.run(*ns(ISP, 'nft', '-f', '-'), input=body)


def names_asked_by():
    path = OUT / 'internet.log'
    seen = sorted({line.split()[1] for line in path.read_text().splitlines() if line.startswith('dns')}) if path.exists() else []
    path.write_text('')
    return seen


def main(package, port):
    OUT.mkdir(exist_ok=True)
    network()
    profiles = {name: install(name, package) for name in SERVERS}
    actions = {'profiles': lambda: profiles, 'start': start, 'stop': stop, 'censor': censor, 'names': names_asked_by,
               'alive': lambda name: RUNNING[name].poll() is None, 'log': lambda name: (OUT / f'{name}.log').read_text()[-3000:], 'run': lambda c: e.run('sh', '-c', c, ok=False).stdout}
    fd = os.open(port, os.O_RDWR | os.O_NOCTTY)
    tty.setraw(fd)
    print('lab ready', flush=True)
    with os.fdopen(fd, 'r+b', buffering=0) as control:
        line = b''
        while True:
            line += control.read(4096)
            while b'\n' in line:
                request, line = line.split(b'\n', 1)
                try:
                    what, *args = json.loads(request)
                    answer = {'ok': actions[what](*args)}
                except Exception as err:  # reported to the Mac, which decides
                    answer = {'error': repr(err)}
                data = json.dumps(answer).encode() + b'\n'
                while data:
                    data = data[control.write(data):]


if __name__ == '__main__':
    main(*sys.argv[1:])
