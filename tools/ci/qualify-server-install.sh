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
exec 4< <(hold 60); read -r -t 10 _ <&4 || fail "test could not take port 443 again"
out="$(bash "$pkg/chimera-setup.sh")" || fail "install with port 443 taken"
grep -q 'WARNING: TCP port 443 is not available' <<<"$out" || fail "no warning about a taken port 443"
grep -q 'In use by: python3' <<<"$out" || fail "warning does not name the other program: $(grep -A2 WARNING <<<"$out")"
echo "PASS: the installer warns when another program keeps port 443"
bash "$pkg/chimera-setup.sh" uninstall --purge > /dev/null || fail "uninstall"
[[ ! -e /etc/chimera && ! -e /usr/local/sbin/chimera-server && ! -e /etc/systemd/system/chimera-server.service ]] || fail "files left behind"
ip link show chimera0 > /dev/null 2>&1 && fail "tunnel interface left behind"
grep -qi chimera <<<"$(nft list tables)" && fail "firewall tables left behind"
[[ "$(sysctl -n net.ipv4.ip_forward)" == "$forward_before" ]] || fail "forwarding setting not restored"
echo "PASS: uninstall leaves nothing behind"
