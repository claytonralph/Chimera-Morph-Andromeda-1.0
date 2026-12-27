#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The server next to other software: Docker, ufw, firewalld, busy ports.

    sudo python3 -B tools/ci/firewalls_linux.py SERVER_PACKAGE_DIR APP_PACKAGE_DIR EVIDENCE_DIR [CASE...]

Every case runs the real program inside the test server's own namespaces (see
e2e_linux.py), installs Chimera there with its setup script, and browses
through the tunnel. Nothing on this machine itself is changed.
"""
import importlib.util
import os
from pathlib import Path
import re
import shutil
import sys

spec = importlib.util.spec_from_file_location('e2e_linux', Path(__file__).with_name('e2e_linux.py'))
e2e = importlib.util.module_from_spec(spec)
sys.modules['e2e_linux'] = e2e
spec.loader.exec_module(e2e)
sys.path.insert(0, str(Path(__file__).parent))
from e2e_ipv6_linux import Lab6, SERVER6  # noqa: E402
check, wait = e2e.check, e2e.wait

HOLD = '''
import socket, sys, time
kept = []
for a in sys.argv[1:]:
    proto, port = a.split('/')
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM if proto == 'tcp' else socket.SOCK_DGRAM)
    s.bind(('0.0.0.0', int(port)))
    if proto == 'tcp': s.listen()
    kept.append(s)
print('held', flush=True)
time.sleep(3600)
'''


class Server(e2e.Lab):
    """The lab, with the setup script working on the test server itself."""

    def on(self, *cmd, ok=False, **kw):
        return e2e.run(*self.inside('srv', *cmd), ok=ok, **kw)

    def private(self, *paths):
        """Gives the test server its own copy of these host directories."""
        for p in paths:
            copy = self.work / ('copy' + p.replace('/', '-'))
            e2e.run('cp', '-a', p, str(copy))
            self.on('mount', '--bind', str(copy), p, ok=True)

    def setup(self, *args, ok=True):
        env = ['env', f'CHIMERA_ROOT={self.root}', 'CHIMERA_LIVE=1', 'CHIMERA_INTERNET_TEST=52.0.0.80/80', 'CHIMERA_NAME_TEST=example.com', *e2e.SETUP]
        p = self.on(*env, 'bash', str(self.server_pkg / 'chimera-setup.sh'), *args, ok=ok)
        with open(self.evidence / 'setup.log', 'a') as f:
            f.write(f'$ {" ".join(args)}\n{re.sub(r"(Key|Cert|Site) = .*", r"\\1 = (hidden)", p.stdout)}{p.stderr}\n')
        return p

    def install(self, *args):
        self.root = self.work / 'server-root'
        self.root.mkdir(exist_ok=True)
        out = self.setup('--binary', str(self.server_pkg / 'chimera-server'), *args).stdout
        self.profile = (self.root / 'etc/chimera/clients/client1.conf').read_text()
        self.load()
        return out

    def load(self):
        """What the systemd service does before it starts."""
        self.on('nft', '-f', str(self.root / 'etc/chimera/firewall.nft'), ok=True)
        self.on('bash', str(self.root / 'etc/chimera/firewall.sh'), 'up', ok=True)

    def unload(self):
        self.on('bash', str(self.root / 'etc/chimera/firewall.sh'), 'down', ok=True)
        self.on('nft', 'delete', 'table', 'inet', 'chimera_setup')

    def browse(self, name):
        check(f'{name}: the server starts', self.start_server())
        self.start_app()
        self.connect()
        check(f'{name}: browsing works through the tunnel', wait(self.tunnelled, 40, .5))
        p = self.setup('check', ok=False)
        check(f'{name}: the check finds nothing wrong', p.returncode == 0 and 'Everything on this server looks right' in p.stdout, '\n'.join(l for l in p.stdout.splitlines() if 'PROBLEM' in l) or p.stderr[-200:])
        check(f'{name}: the check sees traffic from outside', 'traffic from outside arrives' in p.stdout)

    def rules(self):
        """Every rule the other firewalls hold, without counters or ours."""
        return self.on('iptables-save').stdout.count('chimera') + self.on('ip6tables-save').stdout.count('chimera')

    def leave(self, name):
        self.api('/api/disconnect', {})
        self.stop(self.app)
        check(f'{name}: the server stops cleanly', self.stop(self.srv) == 0)
        self.setup('uninstall', '--purge')
        check(f'{name}: uninstall leaves no exception behind', self.rules() == 0 and 'chimera' not in self.on('nft', 'list', 'tables').stdout)


class Server6(Server, Lab6):
    """The same with IPv6 beside IPv4."""


def docker(lab):
    data = lab.work / 'docker'
    data.mkdir()
    if lab.on('mountpoint', '-q', '/sys/fs/cgroup').returncode:
        lab.on('mount', '-t', 'cgroup2', 'none', '/sys/fs/cgroup')
    sock = 'unix:///run/chimera/docker.sock'
    lab.spawn('dockerd', lab.inside('srv', 'dockerd', '--data-root', str(data), '--exec-root', '/run/chimera/docker', '-H', sock, '-p', '/run/chimera/docker.pid'))
    up = wait(lambda: 'DOCKER' in lab.on('iptables', '-S').stdout and lab.on('docker', '-H', sock, 'info').returncode == 0, 60, .5)
    if not check('docker: the Docker service runs on the server', up, '' if up else (lab.evidence / 'dockerd.log').read_text()[-300:]):
        return
    # Docker leaves this to its bridge networks; older versions and many
    # hosts refuse every other forwarded packet.
    lab.on('iptables', '-P', 'FORWARD', 'DROP', ok=True)
    before = lab.on('iptables-save').stdout
    # What a container with published ports looks like, Amnezia's for example.
    lab.on('iptables', '-t', 'nat', '-A', 'DOCKER', '-p', 'udp', '--dport', '51820', '-j', 'DNAT', '--to-destination', '172.17.0.2:51820', ok=True)
    out = lab.install()
    check('docker: a port published by a container is left alone', 'UDP 51820 is used by Docker' in out and 'Endpoint = 198.51.100.10:51820' not in lab.profile, re.findall(r'^Endpoint = .*', lab.profile, re.M))
    check('docker: setup says Docker is there', 'Docker is running here' in out)
    lab.browse('docker')
    # The exception goes missing, as after a firewall was reset by hand.
    lab.on('bash', str(lab.root / 'etc/chimera/firewall.sh'), 'down', ok=True)
    e2e.time.sleep(1)
    check('docker: without the exception there is no internet', not lab.tunnelled())
    # Someone keeps trying to open a website, as people do.
    said = wait(lambda: lab.tunnelled() or lab.status().get('internet') == 'blocked', 120)
    said = said and lab.status().get('internet') == 'blocked'
    check('docker: the app says that the server passes nothing on', said, lab.status().get('internet'))
    p = lab.setup('check', ok=False)
    check('docker: the check names the firewall', p.returncode != 0 and re.search(r"PROBLEM +a firewall stops the devices' internet traffic: iptables", p.stdout), p.stdout[-200:])
    lab.on('bash', str(lab.root / 'etc/chimera/firewall.sh'), 'up', ok=True)
    check('docker: browsing works again', wait(lab.tunnelled, 20, .5))
    check('docker: the app notices', wait(lambda: lab.status().get('internet') == 'ok', 40), lab.status().get('internet'))
    lab.leave('docker')
    check('docker: forwarding stays on for the containers', lab.on('sysctl', '-n', 'net.ipv4.ip_forward').stdout.strip() == '1')
    lab.on('iptables', '-t', 'nat', '-D', 'DOCKER', '-p', 'udp', '--dport', '51820', '-j', 'DNAT', '--to-destination', '172.17.0.2:51820')
    clean = lambda t: sorted(re.sub(r'\[\d+:\d+\]', '', l) for l in t.splitlines() if not l.startswith('#'))
    check("docker: Docker's own rules are as before", clean(before) == clean(lab.on('iptables-save').stdout))


def ufw(lab):
    lab.private('/etc/ufw', '/etc/default')
    lab.on('ufw', '--force', 'reset')
    lab.on('ufw', 'allow', '443/tcp', 'comment', 'my website', ok=True)
    lab.on('ufw', '--force', 'enable', ok=True)
    before = lab.on('ufw', 'show', 'added').stdout
    check('ufw: the firewall is on and refuses forwarding', '-P FORWARD DROP' in lab.on('iptables', '-S', 'FORWARD').stdout)
    lab.install()
    lab.browse('ufw')
    lab.on('ufw', 'reload', ok=True)
    check('ufw: browsing survives a firewall reload', wait(lab.tunnelled, 15, .5))
    lab.leave('ufw')
    after = lab.on('ufw', 'show', 'added').stdout
    check('ufw: uninstall keeps the rules that were there before', after == before, after)


def ipv6(lab):
    """A firewall that refuses to forward IPv6 as well."""
    lab.private('/etc/ufw', '/etc/default')
    lab.on('ufw', '--force', 'reset')
    lab.on('ufw', '--force', 'enable', ok=True)
    check('ipv6: the firewall refuses to forward IPv6', '-P FORWARD DROP' in lab.on('ip6tables', '-S', 'FORWARD').stdout)
    lab.install()
    lab.browse('ipv6')
    check('ipv6: IPv6 websites open through the tunnel', wait(lab.tunnelled6, 15, .5), lab.six())
    lab.on('ufw', 'reload', ok=True)
    check('ipv6: and after a firewall reload', wait(lambda: lab.tunnelled() and lab.tunnelled6(), 15, .5))
    lab.censor('iifname "client" meta nfproto ipv4 drop')
    check('ipv6: the server is reached over IPv6', wait(lambda: lab.tunnelled() and lab.tunnelled6(), 30, .5), lab.transport())
    lab.censor()
    lab.leave('ipv6')


def firewalld(lab):
    lab.private('/etc/firewalld')
    # Its Python bindings belong to the system's own Python, which may not be
    # the one that /usr/bin/python3 points to on a test machine.
    own = Path('/usr/bin/python3.12')
    if own.exists():
        lab.on('mount', '--bind', str(own), '/usr/bin/python3', ok=True)
    lab.on('mkdir', '-p', '/run/dbus', '/run/firewalld')
    lab.spawn('dbus', lab.inside('srv', 'dbus-daemon', '--system', '--nofork', '--nopidfile'))
    wait(lambda: lab.on('test', '-S', '/run/dbus/system_bus_socket').returncode == 0, 10, .2)
    lab.spawn('firewalld', lab.inside('srv', '/usr/bin/python3', shutil.which('firewalld'), '--nofork', '--nopid'))
    if not check('firewalld: the firewall is on', wait(lambda: lab.on('firewall-cmd', '--state').returncode == 0, 30, .5), lab.on('firewall-cmd', '--state').stderr[-200:]):
        return
    lab.on('firewall-cmd', '-q', '--permanent', '--add-port=443/tcp', ok=True)
    lab.on('firewall-cmd', '-q', '--reload', ok=True)
    before = lab.on('firewall-cmd', '--permanent', '--list-all').stdout
    lab.install()
    lab.browse('firewalld')
    lab.leave('firewalld')
    after = lab.on('firewall-cmd', '--permanent', '--list-all').stdout
    check('firewalld: uninstall keeps what was open before', after == before, after)
    check('firewalld: the tunnel is no longer trusted', 'chimera0' not in lab.on('firewall-cmd', '--permanent', '--zone=trusted', '--list-all').stdout)


def ports(lab):
    """A website, WireGuard and others already have Chimera's usual ports."""
    held = ('tcp/443', 'udp/443', 'udp/8443', 'udp/51820', 'udp/4500')
    lab.spawn('holder', lab.inside('srv', sys.executable, '-u', '-c', HOLD, *held))
    wait(lambda: 'held' in (lab.evidence / 'holder.log').read_text(), 10, .1)
    p = lab.on('env', f'CHIMERA_ROOT={lab.work}/none', 'CHIMERA_LIVE=1', 'CHIMERA_INTERNET_TEST=52.0.0.80/80', 'bash', str(lab.server_pkg / 'chimera-setup.sh'), 'check')
    check('ports: the check before installing names them', p.stdout.count('is used by python3') == 5, p.stdout[-300:])
    out = lab.install()
    check('ports: setup leaves all of them alone', out.count('Leaving it alone') == 5, out[:400])
    offered = re.findall(r'^(?:Endpoint|EndpointPool|Autopilot(?:QUIC|HTTP3|TLS)) = (.*)', lab.profile, re.M)
    check('ports: the profile offers none of them', not re.search(r':(443|8443/udp|51820|4500)\b', ' '.join(offered)), offered)
    lab.browse('ports')
    lab.censor('iifname "client" meta l4proto udp drop')
    check('ports: TLS on another port works where UDP is blocked', wait(lambda: lab.transport() == ('tls', True) and lab.tunnelled(), 60), lab.transport())
    lab.censor()
    lab.leave('ports')


def later(lab):
    """Firewalls that are turned on after Chimera."""
    lab.install()
    check('later: the server starts', lab.start_server())
    lab.start_app()
    lab.connect()
    check('later: browsing works', wait(lab.tunnelled, 40, .5))
    lab.on('iptables', '-P', 'FORWARD', 'DROP', ok=True)
    check('later: browsing survives a new default to refuse forwarding', wait(lab.tunnelled, 10, .5))
    lab.private('/etc/ufw', '/etc/default')
    lab.on('ufw', '--force', 'reset')
    lab.on('ufw', '--force', 'enable', ok=True)
    check('later: browsing survives turning ufw on', wait(lab.tunnelled, 10, .5))
    lab.on('ufw', '--force', 'disable', ok=True)
    check('later: browsing survives turning ufw off', wait(lab.tunnelled, 10, .5))
    lab.leave('later')


CASES = {'later': later, 'docker': docker, 'ufw': ufw, 'firewalld': firewalld, 'ports': ports, 'ipv6': ipv6}


def main():
    if os.geteuid() or len(sys.argv) < 4:
        sys.exit(__doc__)
    server, app, evidence = (Path(a).resolve() for a in sys.argv[1:4])
    six = Path('/proc/net/if_inet6').exists()
    for name in sys.argv[4:] or CASES:
        if name == 'ipv6' and not six:
            e2e.log('NOTE: no IPv6 on this machine, its case is left out')
            continue
        e2e.SETUP[1] = 'CHIMERA_PUBLIC_IPV6=' + (SERVER6 if name == 'ipv6' else '')
        (evidence / name).mkdir(parents=True, exist_ok=True)
        lab = (Server6 if name == 'ipv6' else Server)(server, app, evidence / name)
        try:
            lab.network()
            lab.root = lab.work / 'server-root'
            CASES[name](lab)
        except Exception as e:  # a broken case must not hide the others
            check(f'{name}: runs to the end', False, repr(e))
        finally:
            lab.cleanup()
            e2e.procs.clear()
    bad = [r for r in e2e.results if not r['passed']]
    e2e.log(f'{len(e2e.results) - len(bad)} of {len(e2e.results)} checks passed')
    sys.exit(bool(bad))


if __name__ == '__main__':
    main()
