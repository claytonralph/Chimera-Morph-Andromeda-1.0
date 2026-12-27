#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Installs the packaged server as a real systemd service on a disposable
# machine, adds a device, and checks that uninstall removes everything.
#   sudo bash tools/ci/qualify-server-install.sh SERVER_PACKAGE_DIR [OLDER_PACKAGE_DIR]
# With an older released package, it also updates a server from that version.
set -euo pipefail
pkg="$(cd "${1:?usage: qualify-server-install.sh SERVER_PACKAGE_DIR}" && pwd)"
old="${2:+$(cd "$2" && pwd)}"
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
# A documentation address: nothing connects to this server.
export CHIMERA_PUBLIC_IPV4=203.0.113.7 CHIMERA_PUBLIC_IPV6=
fail() { echo "FAIL: $*" >&2; journalctl -u chimera-server -n 40 --no-pager >&2 || true; exit 1; }
forward_before="$(sysctl -n net.ipv4.ip_forward)"
# Some hosted machines run a service of their own on port 443. The installer
# must leave it alone and take another port.
# e2e_linux.py covers the port 443 transports on every machine.
holder="$(ss -Hltnp 'sport = :443' | sed -n 's/.*users:(("\([^"]*\)".*/\1/p' | head -n 1)"
echo "Before the install: $(bash "$pkg/chimera-setup.sh" check | grep -E 'ok|note|PROBLEM|Ready')"
[[ ! -e /etc/chimera ]] || fail "the check before an install changed something"
echo "PASS: the check before an install changes nothing"
out="$(bash "$pkg/chimera-setup.sh")" || fail "install"
tls_port="$(sed -n 's/^AP_TLS_PORT=//p' /etc/chimera/setup.env)"
systemctl is-active --quiet chimera-server || fail "service is not running"
echo "PASS: installs and runs as a systemd service"
grep -q 'inet 10.203.71.1/' <<<"$(ip -4 addr show chimera0)" || fail "tunnel address"
echo "PASS: tunnel interface is up"
if [[ -n "$holder" ]]; then
  if [[ "$tls_port" == 443 ]] || ! grep -q "TCP 443 is used by" <<<"$out"; then fail "installer did not leave port 443 to $holder"; fi
  echo "PASS: the installer leaves port 443 to $holder and uses TCP $tls_port"
else
  [[ "$tls_port" == 443 ]] || fail "TLS is on $tls_port although 443 is free"
fi
grep -q 'WARNING' <<<"$out" && fail "unexpected installer warning: $(grep -A2 WARNING <<<"$out")"
grep -qi '<html' <<<"$(curl -ksS --max-time 10 "https://127.0.0.1:$tls_port/")" || fail "website on TCP $tls_port"
echo "PASS: TCP $tls_port serves the website to visitors"
grep -q "VPN DNS relay active" <<<"$(journalctl -u chimera-server -n 200 --no-pager)" || fail "VPN DNS relay"
echo "PASS: VPN DNS relay is running"
bash "$pkg/chimera-setup.sh" add-client laptop > /dev/null || fail "add-client"
sleep 3
systemctl is-active --quiet chimera-server || fail "service after add-client"
grep -q 'client1 laptop' <<<"$(bash "$pkg/chimera-setup.sh" status)" || fail "status"
echo "PASS: adds a second device and stays running"
# This machine has its own address, not the one the profile names; everything
# else has to be right.
found="$(bash "$pkg/chimera-setup.sh" check || true)"
wrong="$(grep PROBLEM <<<"$found" | grep -v "server's address is now" || true)"
[[ -z "$wrong" ]] || fail "the check reports: $wrong"
echo "PASS: the check finds the running server in order"
systemctl stop chimera-server
grep -q 'PROBLEM  the service is not running' <<<"$(bash "$pkg/chimera-setup.sh" check || true)" || fail "the check misses a stopped service"
grep -q -- '--comment chimera' <<<"$(iptables -S 2>/dev/null)" && fail "firewall exceptions outlive the service"
echo "PASS: the check reports a stopped service"
grep -q "PROBLEM.*running" <<<"$(bash "$pkg/chimera-setup.sh" check --fix || true)" && fail "check --fix did not start the service"
systemctl is-active --quiet chimera-server || fail "service after check --fix"
echo "PASS: check --fix repairs it"
systemctl restart chimera-server || fail "restart"
sleep 3
systemctl is-active --quiet chimera-server || fail "service after restart"
echo "PASS: restarts"
if [[ -z "$holder" ]]; then
  # Port 443 taken for a moment at startup must not cost the server its
  # port 443 transports.
  hold() { python3 -c 'import socket,sys,time
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0",443)); s.listen(); print("held",flush=True); time.sleep(float(sys.argv[1]))' "$1"; }
  systemctl stop chimera-server
  exec 3< <(hold 5); read -r -t 10 _ <&3 || fail "test could not take port 443"
  systemctl start chimera-server
  sleep 12
  grep -qi '<html' <<<"$(curl -ksS --max-time 10 https://127.0.0.1/)" || fail "port 443 not recovered after being busy at startup"
  echo "PASS: a port that is briefly busy at startup is recovered"
  bash "$pkg/chimera-setup.sh" uninstall --purge > /dev/null || fail "uninstall"
  exec 4< <(hold 90); read -r -t 10 _ <&4 || fail "test could not take port 443 again"
  out="$(bash "$pkg/chimera-setup.sh")" || fail "install with port 443 taken"
  grep -q 'TCP 443 is used by python3. Leaving it alone; the TLS transport uses TCP 8443' <<<"$out" || fail "a taken port 443: $(grep 443 <<<"$out")"
  grep -qi '<html' <<<"$(curl -ksS --max-time 10 https://127.0.0.1:8443/)" || fail "website on TCP 8443"
  echo "PASS: the installer leaves port 443 to a program that has it"
fi
bash "$pkg/chimera-setup.sh" uninstall --purge > /dev/null || fail "uninstall"
[[ ! -e /etc/chimera && ! -e /usr/local/sbin/chimera-server && ! -e /etc/systemd/system/chimera-server.service ]] || fail "files left behind"
ip link show chimera0 > /dev/null 2>&1 && fail "tunnel interface left behind"
grep -qi chimera <<<"$(nft list tables)" && fail "firewall tables left behind"
[[ "$(sysctl -n net.ipv4.ip_forward)" == "$forward_before" ]] || fail "forwarding setting not restored"
grep -q -- '--comment chimera' <<<"$(iptables -S 2>/dev/null; ip6tables -S 2>/dev/null)" && fail "firewall exceptions left behind"
echo "PASS: uninstall leaves nothing behind"

if [[ -n "$old" ]]; then
  for port_holder in $(ss -Hltnp 'sport = :443' | grep python3 | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u); do kill "$port_holder"; done
  bash "$old/chimera-setup.sh" > /dev/null || fail "install of the older version"
  before="$(/usr/local/sbin/chimera-server version)"
  keys="$(cat /etc/chimera/server.conf /etc/chimera/clients/client1.conf | sha256sum)"
  secret="$(grep -h Key /etc/chimera/clients/client1.conf)"
  bash "$pkg/chimera-setup.sh" update || fail "update"
  after="$(/usr/local/sbin/chimera-server version)"
  [[ "$before" != "$after" ]] || fail "still $after after the update"
  [[ "$(cat /etc/chimera/server.conf /etc/chimera/clients/client1.conf | sha256sum)" == "$keys" ]] || fail "the update changed keys or profiles"
  systemctl is-active --quiet chimera-server || fail "service after the update"
  if [[ -e /proc/net/if_inet6 && "$(sysctl -n net.ipv6.conf.all.disable_ipv6)" == 0 ]]; then
    # Forwarding stays on beside Docker, and hosted machines have it. Without
    # it, everything has to be as it was.
    if systemctl is-active --quiet docker; then
      systemctl stop docker.socket docker
      for link in $(ip -o link show type bridge | cut -d: -f2); do ip link delete "$link"; done
    fi
    ra="$(sysctl -a 2>/dev/null | grep -E '^net\.ipv6\.conf\..*\.(accept_ra|forwarding) ' | grep -v chimera0 || true)"
    CHIMERA_PUBLIC_IPV6=2001:db8::7 bash "$pkg/chimera-setup.sh" enable-ipv6 > /dev/null || fail "enable-ipv6"
    grep -q 'inet6 fd' <<<"$(ip -6 addr show chimera0)" || fail "no IPv6 address on the tunnel"
    [[ "$(sysctl -n net.ipv6.conf.all.forwarding)" == 1 ]] || fail "IPv6 is not forwarded"
    grep -q 'ip6 saddr .* masquerade' <<<"$(nft list ruleset)" || fail "no address translation for IPv6"
    grep -q '^AllowedIPs = 0.0.0.0/0, ::/0$' /etc/chimera/clients/client1.conf || fail "the profile has no IPv6"
    [[ "$(grep -h Key /etc/chimera/clients/client1.conf)" == "$secret" ]] || fail "enable-ipv6 changed the keys"
    echo "PASS: enable-ipv6 on a server that was updated"
  fi
  bash "$pkg/chimera-setup.sh" uninstall --purge > /dev/null || fail "uninstall after the update"
  grep -qi chimera <<<"$(nft list ruleset; ls /etc/systemd/system)" && fail "something left behind after update and uninstall"
  if [[ -n "${ra:-}" ]]; then
    [[ "$(sysctl -a 2>/dev/null | grep -E '^net\.ipv6\.conf\..*\.(accept_ra|forwarding) ' | grep -v chimera0)" == "$ra" ]] || fail "IPv6 settings not restored: $(diff <(echo "$ra") <(sysctl -a 2>/dev/null | grep -E '^net\.ipv6\.conf\..*\.(accept_ra|forwarding) '))"
    echo "PASS: uninstall puts the IPv6 settings back"
  fi
  echo "PASS: updates $before to $after; keys and profiles stay"
fi
