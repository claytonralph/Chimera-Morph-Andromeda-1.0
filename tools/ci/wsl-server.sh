#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# The other end for qualify-windows-live.ps1: a real Chimera server inside
# WSL on the Windows test machine, with a small "internet" behind it (one
# website, a DNS server, the address the app asks for its internet check).
#
#   wsl-server.sh prepare SERVER_PACKAGE.tar.gz PROFILE_OUT BACKUP_PROFILE_OUT   install both servers, write their profiles
#   wsl-server.sh serve                                       run the server (stays in the foreground)
#   wsl-server.sh block address A | main | ipv4 | ports "P P" | udp | internet
#   wsl-server.sh unblock
set -euo pipefail
work=/opt/chimera-test
first=198.51.100.10 second=198.51.100.11 web=52.0.0.80
# IPv6 beside it: the way there leads through $gate6.
gate6=2a00:1:10::10 first6=2a00:1:20::10 web6=2a00:1:52::80
# A second server, on a machine of its own on the internet behind this one.
backup=198.51.101.10
setup() { # setup ROOT IPV4 IPV6 EGRESS OPTIONS...
  local root="$1" v4="$2" v6="$3" egress="$4"; shift 4
  mkdir -p "$root"
  CHIMERA_ROOT="$root" SYSTEMCTL=true CHIMERA_PUBLIC_IPV4="$v4" CHIMERA_PUBLIC_IPV6="$v6" CHIMERA_EGRESS="$egress" \
    bash "$work/package/chimera-setup.sh" "$@" > /dev/null
}
case "${1:?command}" in
prepare)
  DEBIAN_FRONTEND=noninteractive apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nftables iproute2 iptables python3 > /dev/null
  rm -rf "$work"; mkdir -p "$work/package" "$work/root"
  tar -xzf "$2" -C "$work/package" --strip-components=1
  test -c /dev/net/tun || modprobe tun || true
  test -c /dev/net/tun || { echo "no TUN in this kernel" >&2; exit 1; }
  ip addr replace "$first/24" dev eth0
  ip addr replace "$second/24" dev eth0
  ip netns del internet 2>/dev/null || true
  ip netns add internet
  ip link add web0 type veth peer name eth0 netns internet
  ip addr add 52.0.0.1/24 dev web0; ip link set web0 up
  ip -n internet addr add "$web/24" dev eth0
  ip -n internet addr add 1.1.1.1/32 dev lo
  ip -n internet link set lo up; ip -n internet link set eth0 up
  ip -n internet route add default via 52.0.0.1
  ip route replace 1.1.1.1/32 via "$web"
  test -e /proc/net/if_inet6 || { echo "no IPv6 in this kernel" >&2; exit 1; }
  sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.eth0.disable_ipv6=0
  ip addr replace "$gate6/64" dev eth0 nodad
  ip addr replace "$first6/128" dev eth0 nodad
  ip addr replace 2a00:1:52::1/64 dev web0 nodad
  ip -n internet addr add "$web6/64" dev eth0 nodad
  ip -n internet -6 route add default via 2a00:1:52::1
  python3 - "$(dirname "$0")/e2e_linux.py" "$work/web.py" <<'PY'
import re, sys
source = open(sys.argv[1]).read()
open(sys.argv[2], 'w').write(re.search(r"WEB_SERVICE = r'''(.*?)'''", source, re.S)[1])
source = open(sys.argv[1].replace('e2e_linux', 'e2e_ipv6_linux')).read()
open(sys.argv[2].replace('web.py', 'web6.py'), 'w').write(re.search(r"WEB6_SERVICE = r'''(.*?)'''", source, re.S)[1])
PY
  ip netns del backup 2>/dev/null || true
  ip netns add backup
  ip link add back0 netns internet type veth peer name eth0 netns backup
  ip -n internet addr add 198.51.101.1/24 dev back0; ip -n internet link set back0 up
  ip netns exec internet sysctl -qw net.ipv4.ip_forward=1
  ip route replace 198.51.101.0/24 via "$web"
  ip -n backup addr add "$backup/24" dev eth0
  ip -n backup link set lo up; ip -n backup link set eth0 up
  ip -n backup route add default via 198.51.101.1
  setup "$work/root" "$first" "$first6" web0 --extra-addresses "$second"
  setup "$work/backup" "$backup" "" eth0
  cp "$work/root/etc/chimera/clients/client1.conf" "$3"
  cp "$work/backup/etc/chimera/clients/client1.conf" "$4"
  echo "prepared $("$work/package/chimera-server" version) on $(uname -r), address $(ip -4 -br addr show eth0 | awk '{print $3}')"
  ;;
serve)
  rm -f /etc/resolv.conf; echo "nameserver $web" > /etc/resolv.conf
  ip netns exec internet python3 "$work/web.py" "$work/internet.log" &
  ip netns exec internet python3 "$work/web6.py" "$web6" 80 &
  nft -f "$work/root/etc/chimera/firewall.nft"
  bash "$work/root/etc/chimera/firewall.sh" up || true
  mkdir -p /run/chimera /var/lib/chimera
  ip netns exec backup nft -f "$work/backup/etc/chimera/firewall.nft"
  ip netns exec backup bash "$work/backup/etc/chimera/firewall.sh" up || true
  ip netns exec backup unshare -m bash -c "mount --make-rprivate /; mount -t tmpfs tmpfs /run; exec $work/backup/usr/local/sbin/chimera-server --config $work/backup/etc/chimera/server.conf --interface chimera0 --gateway eth0" &
  exec "$work/root/usr/local/sbin/chimera-server" --config "$work/root/etc/chimera/server.conf" --interface chimera0 --gateway web0 --endurance-probe
  ;;
block)
  "$0" unblock
  case "$2" in
    address) rule="ip daddr $3 drop" ;;
    main) rule="ip daddr { $first, $second } drop; add rule inet censor in iifname eth0 ip6 daddr $first6 drop" ;;
    ipv4) rule="ip daddr { $first, $second } drop" ;;
    ports) rule="udp dport { ${3// /, } } drop" ;;
    udp) rule='meta l4proto udp drop' ;;
    internet) rule='' ;;
    *) exit 2 ;;
  esac
  if [[ -n "$rule" ]]; then
    nft "add table inet censor; add chain inet censor in { type filter hook prerouting priority -300; }; add rule inet censor in iifname eth0 $rule"
  else
    nft 'add table inet censor; add chain inet censor through { type filter hook forward priority -300; }; add rule inet censor through iifname chimera0 drop'
  fi
  ;;
unblock) nft delete table inet censor 2>/dev/null || true ;;
*) exit 2 ;;
esac
