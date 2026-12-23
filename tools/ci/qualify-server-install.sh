#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Installs the packaged server as a real systemd service on a disposable
# machine, adds a device, and checks that uninstall removes everything.
#   sudo bash tools/ci/qualify-server-install.sh SERVER_PACKAGE_DIR
set -euo pipefail
pkg="$(cd "${1:?usage: qualify-server-install.sh SERVER_PACKAGE_DIR}" && pwd)"
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
# A documentation address: nothing connects to this server.
export CHIMERA_PUBLIC_IPV4=203.0.113.7 CHIMERA_PUBLIC_IPV6=
fail() { echo "FAIL: $*" >&2; journalctl -u chimera-server -n 40 --no-pager >&2 || true; exit 1; }
forward_before="$(sysctl -n net.ipv4.ip_forward)"
bash "$pkg/chimera-setup.sh" > /dev/null || fail "install"
systemctl is-active --quiet chimera-server || fail "service is not running"
echo "PASS: installs and runs as a systemd service"
grep -q 'inet 10.203.71.1/' <<<"$(ip -4 addr show chimera0)" || fail "tunnel address"
echo "PASS: tunnel interface is up"
grep -qi '<html' <<<"$(curl -ksS --max-time 10 https://127.0.0.1/)" || fail "website on TCP 443"
grep -q "VPN DNS relay active" <<<"$(journalctl -u chimera-server -n 200 --no-pager)" || fail "VPN DNS relay"
echo "PASS: VPN DNS relay is running"
echo "PASS: TCP 443 serves the website to visitors"
bash "$pkg/chimera-setup.sh" add-client laptop > /dev/null || fail "add-client"
sleep 3
systemctl is-active --quiet chimera-server || fail "service after add-client"
grep -q 'client1 laptop' <<<"$(bash "$pkg/chimera-setup.sh" status)" || fail "status"
echo "PASS: adds a second device and stays running"
systemctl restart chimera-server || fail "restart"
sleep 3
systemctl is-active --quiet chimera-server || fail "service after restart"
echo "PASS: restarts"
bash "$pkg/chimera-setup.sh" uninstall --purge > /dev/null || fail "uninstall"
[[ ! -e /etc/chimera && ! -e /usr/local/sbin/chimera-server && ! -e /etc/systemd/system/chimera-server.service ]] || fail "files left behind"
ip link show chimera0 > /dev/null 2>&1 && fail "tunnel interface left behind"
grep -qi chimera <<<"$(nft list tables)" && fail "firewall tables left behind"
[[ "$(sysctl -n net.ipv4.ip_forward)" == "$forward_before" ]] || fail "forwarding setting not restored"
echo "PASS: uninstall leaves nothing behind"
