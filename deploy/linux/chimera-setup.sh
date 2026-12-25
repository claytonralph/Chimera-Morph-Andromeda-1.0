#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Chimera one-command server setup for a fresh Linux VPS.
#
#   sudo bash chimera-setup.sh                 install, start, print the first client profile
#   sudo bash chimera-setup.sh add-client NAME add another device and print its profile
#   sudo bash chimera-setup.sh show-client NAME print a saved client profile again
#   sudo bash chimera-setup.sh add-address IP  tell the apps about another public IPv4
#                                              address of this server, to hop to
#   sudo bash chimera-setup.sh status          service, firewall and client summary
#   sudo bash chimera-setup.sh enable-disguise [--domain NAME] [--site-dir DIR]
#                                              turn the website disguise on for an
#                                              earlier install and update its profiles
#   sudo bash chimera-setup.sh enable-obfuscation
#                                              turn AmneziaWG obfuscation on for an
#                                              earlier install and update its profiles
#   sudo bash chimera-setup.sh uninstall [--purge]
#
# What install does:
#   1. finds a chimera-server binary (next to this script with SHA256SUMS.txt,
#      --binary PATH, or builds it when run from a source checkout with Go),
#   2. creates server and first-client keys and an ordinary direct server
#      configuration with every Chimera engine on,
#   3. opens UDP 51820 and three spare ports (4500, 3478 and one chosen at
#      random for this server, by default) that are redirected to 51820, so a network that blocks one port can fail over,
#      plus the Chimera Autopilot transports: QUIC on UDP 8443, HTTP/3 on
#      UDP 443 and padded TLS on TCP 443,
#   4. installs and starts the systemd service,
#   5. prints the client profile (and a QR code when qrencode is installed)
#      with the spare ports, and the server's IPv6 address when it has one,
#      in EndpointPool, and the Autopilot transports with their certificates:
#      the app picks whatever gets through on each network, nothing to set up.
#
# Post-quantum protection is always on: every device gets its own random
# 256-bit preshared key, which the tunnel mixes into every session, and the
# app and server replace it every 20 minutes with a hybrid ML-KEM-768 +
# X25519 key exchange inside the tunnel (UDP 51831 on the tunnel address).
#
# Full tunnel is the default: the server becomes the devices' internet
# gateway (forwarding + NAT through its default-route interface, and a DNS
# relay on the tunnel address), and each profile sends all IPv4 traffic and
# DNS through Chimera. The app then turns on its kill switch: if the tunnel
# drops, the device has no internet instead of leaking. --split-tunnel
# keeps the old behaviour (only the server's tunnel address is reachable).
#
# Chimera Autopilot is on by default: the server also listens for QUIC,
# HTTP/3 and padded TLS, each device gets its own certificate from a private
# CA kept in /etc/chimera/autopilot, and the app climbs from direct UDP to
# whichever transport the network lets through. --no-autopilot turns it off.
#
# The website disguise is on with Autopilot: on TCP 443, UDP 443 and UDP 8443
# the server is an ordinary website to anyone but your devices. It shows a
# self-signed certificate named after this machine (like a stock web server
# install) and a small generated site in /etc/chimera/site, which you may
# replace with your own files (keep an index.html). Devices prove themselves
# inside the encrypted connection, so a censor probing the server, or
# replaying recorded traffic, only ever sees the website. --domain NAME names
# the certificate and site after a domain that points here, and devices then
# send it as the server name; without it they send none. --no-disguise keeps
# the older client-certificate carriers.
#
# AmneziaWG obfuscation is on by default: the tunnel's own UDP packets stop
# looking like WireGuard. A few junk packets of random size go out before
# each handshake, every message gets random padding (so none keeps
# WireGuard's fixed sizes, keepalives included) and a random header, and a
# shared key masks the rest, so every byte looks random. The values are
# random per server and shared by the server and all its devices
# (/etc/chimera/obfuscation.conf); the tunnel MTU is 1380 instead of 1420.
# --no-obfuscation leaves it off.
#
# A server with several public IPv4 addresses can offer them all: the app keeps
# connections open to different ones and moves over when one is blocked. Name
# them with --extra-addresses "IP IP" or later with add-address.
#
# Options (install): --port N  --spare-ports "4500 3478"  --endpoint HOST_OR_IP
#   --extra-addresses "IP IP"
#   --client NAME  --binary PATH  --no-firewall  --split-tunnel  --no-autopilot
#   --domain NAME  --site-dir DIR  --no-disguise  --no-obfuscation
#
# Only Chimera's own resources are created: /etc/chimera, the binary, the
# chimera-server unit with a drop-in, and the nftables table "chimera_setup".
# uninstall removes them again (configuration and keys only with --purge).
set -euo pipefail

ROOT="${CHIMERA_ROOT:-}"            # test hook: install under a scratch root
SYSTEMCTL="${SYSTEMCTL:-systemctl}"
NFT="${NFT:-nft}"
CONFIG_DIR="$ROOT/etc/chimera"
CLIENT_DIR="$CONFIG_DIR/clients"
SERVER_CONF="$CONFIG_DIR/server.conf"
SETUP_ENV="$CONFIG_DIR/setup.env"
OBFS_FILE="$CONFIG_DIR/obfuscation.conf"
FIREWALL_NFT="$CONFIG_DIR/firewall.nft"
BIN="$ROOT/usr/local/sbin/chimera-server"
UNIT="$ROOT/etc/systemd/system/chimera-server.service"
DROPIN_DIR="$ROOT/etc/systemd/system/chimera-server.service.d"
DROPIN="$DROPIN_DIR/10-chimera-setup.conf"
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SUBNET_PREFIX="10.203.71"           # matches the desktop app's direct setup
TABLE="chimera_setup"

PORT=51820
SPARE_PORTS=""                       # default: see default_spare_ports
EXTRA_ADDRESSES=""
AUTOPILOT=1
AP_QUIC_PORT=8443                   # UDP
AP_HTTP3_PORT=443                   # UDP
AP_TLS_PORT=443                     # TCP
AUTOPILOT_DIR="$CONFIG_DIR/autopilot"
DISGUISE=1
OBFUSCATION=1
DOMAIN=""
SITE_DIR="$CONFIG_DIR/site"
ENDPOINT=""
CLIENT="client1"
BINARY=""
FIREWALL=1
FULL_TUNNEL=1
EGRESS=""
TUNNEL_DNS="10.203.71.1"
PQ_PORT=51831                       # post-quantum key renewal, inside the tunnel only

say()  { printf '%s\n' "$*"; }
step() { printf '\n==> %s\n' "$*"; }
die()  { printf 'Error: %s\n' "$*" >&2; exit 1; }

need_root() {
  [[ -n "$ROOT" || $EUID -eq 0 ]] || die "run as root: sudo bash $0 $*"
}

valid_name() { [[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$ ]]; }
valid_host() { [[ ${#1} -le 253 && "$1" =~ ^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$ && ! "$1" =~ ^[0-9.]+$ ]]; }

# site_name: what the website certificate is named after when no domain is
# given: this machine's name, as a stock self-signed certificate would be.
site_name() {
  local n
  n="$(hostname -f 2>/dev/null || hostname 2>/dev/null || true)"
  n="${n,,}"
  if valid_host "$n"; then printf '%s' "$n"; else printf 'server-%04d' "$((RANDOM % 10000))"; fi
}
# One port differs on every server, so a list of Chimera's usual ports does not
# block them all. It stays clear of the range most systems use for outgoing
# connections (from 32768).
default_spare_ports() {
  local p
  p="${CHIMERA_RANDOM_PORT:-$(rand_between 10000 32000)}"
  while [[ "$p" == "$PORT" ]]; do p="$(rand_between 10000 32000)"; done
  printf '4500 3478 %s' "$p"
}
valid_v4() {
  local IFS=. o
  [[ "$1" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || return 1
  for o in $1; do [[ "$o" == 0 || "$o" != 0* ]] && (( o <= 255 )) || return 1; done
}
check_extra_address() {
  valid_v4 "$1" || die "$1 is not an IPv4 address"
  [[ -n "$ROOT" || -n "${CHIMERA_ALLOW_PRIVATE_ADDRESS:-}" ]] || is_public_v4 "$1" || die "$1 is not a public address"
  [[ "$1" != "$ENDPOINT" ]] || die "$1 is already this server's main address"
}
valid_port() { [[ "$1" =~ ^[0-9]+$ ]] && (( $1 >= 1 && $1 <= 65535 )); }

# ---------------------------------------------------------------- checks
preflight() {
  step "Checking this server"
  [[ "$(uname -s)" == Linux ]] || die "Linux is required"
  case "$(uname -m)" in x86_64|amd64|aarch64|arm64) ;; *) die "unsupported CPU: $(uname -m)";; esac
  command -v ip >/dev/null || die "iproute2 (ip) is required"
  if [[ -z "$ROOT" ]]; then
    [[ -d /run/systemd/system ]] || die "systemd is required"
    [[ -c /dev/net/tun ]] || die "/dev/net/tun is missing; enable TUN for this VPS in your provider's panel"
  fi
  if [[ -e "$UNIT" ]]; then
    die "Chimera is already installed here. Use 'add-client NAME', 'status' or 'uninstall'."
  fi
  if [[ -e "$SERVER_CONF" ]]; then
    die "keys from an earlier install are still in $CONFIG_DIR. Back them up if needed, then run: sudo bash $0 uninstall --purge"
  fi
  # A scratch-root setup is a fixture only; it must never install host packages.
  # The real installation still requires nftables and validates rules below.
  if [[ -z "$ROOT" ]] && (( FIREWALL )) && ! command -v "$NFT" >/dev/null; then
    if command -v apt-get >/dev/null; then
      say "Installing nftables (needed to open the ports)…"
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nftables >/dev/null
    elif command -v dnf >/dev/null; then
      dnf install -y -q nftables >/dev/null
    fi
    command -v "$NFT" >/dev/null || die "nftables (nft) is required to open ports; install it or use --no-firewall"
  fi
  local p
  valid_port "$PORT" || die "invalid --port $PORT"
  for p in $SPARE_PORTS; do
    if ! valid_port "$p" || [[ "$p" == "$PORT" ]]; then die "invalid spare port $p"; fi
    if (( AUTOPILOT )) && [[ "$p" == "$AP_QUIC_PORT" || "$p" == "$AP_HTTP3_PORT" ]]; then
      die "spare port $p is used by Autopilot (QUIC $AP_QUIC_PORT, HTTP/3 $AP_HTTP3_PORT); pick others or use --no-autopilot"
    fi
  done
  local fw=""; (( FIREWALL )) && fw=", nftables"
  say "ok: $(uname -sm), systemd, TUN, iproute2$fw"
}

# Spare ports already used by another local UDP service are skipped.
usable_spare_ports() {
  local p out=""
  for p in $SPARE_PORTS; do
    if command -v ss >/dev/null && [[ -n "$(ss -Hulpn "sport = :$p" 2>/dev/null)" ]]; then
      say "  spare port $p is in use by another service; skipping it" >&2
      continue
    fi
    out+="$p "
  done
  printf '%s' "${out% }"
}

# ---------------------------------------------------------------- binary
find_binary() {
  step "Getting chimera-server"
  local stage="$1"
  if [[ -n "$BINARY" ]]; then
    [[ -f "$BINARY" && -x "$BINARY" ]] || die "--binary $BINARY is not an executable file"
    install -m 0755 "$BINARY" "$stage/chimera-server"
    say "using $BINARY"
  elif [[ -f "$HERE/chimera-server" && -f "$HERE/SHA256SUMS.txt" ]]; then
    (cd "$HERE" && grep -E '[ *]chimera-server$' SHA256SUMS.txt | sha256sum --strict -c --quiet -) ||
      die "chimera-server does not match SHA256SUMS.txt"
    install -m 0755 "$HERE/chimera-server" "$stage/chimera-server"
    say "using the verified package binary"
  elif [[ -f "$HERE/../../go.work" && -d "$HERE/../../apps/chimera/cmd/chimera-server" ]]; then
    command -v go >/dev/null || die "no package binary found and Go is not installed to build one (see docs: install Go 1.27.5, or pass --binary)"
    local src work_backup
    src="$(cd "$HERE/../.." && pwd)"
    say "building from source in $src (first build downloads modules; this can take a few minutes)…"
    work_backup="$(mktemp)"
    cp "$src/go.work" "$work_backup"
    # prepare_awg.py and prepare_quic.py point go.work at the verified,
    # hooked upstream modules; restore it after.
    if ! (cd "$src" && go mod download all && python3 -B tools/prepare_awg.py >/dev/null &&
          python3 -B tools/prepare_quic.py >/dev/null &&
          CGO_ENABLED=0 go build -trimpath -buildvcs=false -o "$stage/chimera-server" ./apps/chimera/cmd/chimera-server); then
      cp "$work_backup" "$src/go.work"; rm -f "$work_backup"
      die "building chimera-server failed"
    fi
    cp "$work_backup" "$src/go.work"; rm -f "$work_backup"
    say "built $(du -h "$stage/chimera-server" | cut -f1) binary"
  else
    die "no chimera-server found: put it next to this script with SHA256SUMS.txt, pass --binary PATH, or run from a source checkout"
  fi
}

# ---------------------------------------------------------------- network
is_public_v4() {
  local ip="$1"
  [[ "$ip" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)\.([0-9]+)$ ]] || return 1
  local a=${BASH_REMATCH[1]} b=${BASH_REMATCH[2]}
  (( a == 10 || a == 127 || a == 0 || a >= 224 )) && return 1
  (( a == 172 && b >= 16 && b <= 31 )) && return 1
  (( a == 192 && b == 168 )) && return 1
  (( a == 100 && b >= 64 && b <= 127 )) && return 1
  (( a == 169 && b == 254 )) && return 1
  return 0
}

detect_addresses() {
  step "Finding this server's public address"
  PUBLIC_V4="${CHIMERA_PUBLIC_IPV4-}"
  PUBLIC_V6="${CHIMERA_PUBLIC_IPV6-}"
  if [[ -n "$ENDPOINT" ]]; then
    say "using --endpoint $ENDPOINT"
  fi
  if [[ -z "${CHIMERA_PUBLIC_IPV4+x}" ]]; then
    local v4
    v4="$( { ip -4 route get 1.1.1.1 2>/dev/null || true; } | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -1)"
    if is_public_v4 "$v4"; then
      PUBLIC_V4="$v4"
    elif [[ -z "$ENDPOINT" ]] && command -v curl >/dev/null; then
      # Behind 1:1 NAT (common on clouds) the local address is private; ask
      # once which address the internet sees.
      v4="$(curl -4 -fsS --max-time 5 https://api.ipify.org 2>/dev/null || true)"
      is_public_v4 "$v4" && PUBLIC_V4="$v4"
    fi
  fi
  if [[ -z "${CHIMERA_PUBLIC_IPV6+x}" ]]; then
    PUBLIC_V6="$( { ip -6 route get 2606:4700:4700::1111 2>/dev/null || true; } | sed -n 's/.* src \([0-9a-fA-F:]*\).*/\1/p' | head -1)"
    [[ "$PUBLIC_V6" =~ ^(2|3)[0-9a-fA-F]{3}: ]] || PUBLIC_V6=""
  fi
  if [[ -z "$ENDPOINT" ]]; then
    if [[ -n "$PUBLIC_V4" ]]; then ENDPOINT="$PUBLIC_V4"
    elif [[ -n "$PUBLIC_V6" ]]; then ENDPOINT="$PUBLIC_V6"
    else die "could not find a public address; pass --endpoint YOUR.SERVER.IP"
    fi
  fi
  say "endpoint: $ENDPOINT${PUBLIC_V6:+  (IPv6 spare: $PUBLIC_V6)}"
  if (( FULL_TUNNEL )); then
    EGRESS="${CHIMERA_EGRESS:-$( { ip -4 route show default 2>/dev/null || true; } | sed -n 's/.* dev \([^ ]*\).*/\1/p' | sort -u)}"
    [[ -n "$EGRESS" && "$EGRESS" != *$'\n'* ]] ||
      die "full tunnel needs one IPv4 default route to share; found '${EGRESS//$'\n'/ }'. Pass --split-tunnel, or set CHIMERA_EGRESS=<interface>"
    say "internet gateway for devices: via $EGRESS (full tunnel, VPN DNS on $TUNNEL_DNS)"
  fi
}

host_port() {  # host_port HOST PORT -> HOST:PORT with IPv6 brackets
  if [[ "$1" == *:* ]]; then printf '[%s]:%s' "$1" "$2"; else printf '%s:%s' "$1" "$2"; fi
}

# EndpointPool needs a literal IP Endpoint, so a DNS-name endpoint gets no
# pool (the name itself can point to a new address instead).
endpoint_pool() {
  local spares="$1" entries=() p
  local primary_ip=""
  [[ "$ENDPOINT" =~ ^[0-9.]+$ || "$ENDPOINT" == *:* ]] && primary_ip="$ENDPOINT"
  [[ -n "$primary_ip" ]] || return 0
  for p in $spares; do entries+=("$(host_port "$primary_ip" "$p")"); done
  local a
  for a in $EXTRA_ADDRESSES; do
    for p in "$PORT" $spares; do entries+=("$(host_port "$a" "$p")"); done
  done
  # The client's full tunnel carries IPv4 only and its kill switch blocks
  # IPv6, so IPv6 spares are offered to split-tunnel profiles only.
  if [[ -n "$PUBLIC_V6" && "$primary_ip" != "$PUBLIC_V6" ]] && (( ! FULL_TUNNEL )); then
    entries+=("$(host_port "$PUBLIC_V6" "$PORT")")
    for p in $spares; do entries+=("$(host_port "$PUBLIC_V6" "$p")"); done
  fi
  local IFS=,
  printf '%s' "${entries[*]:0:16}"
}

# ---------------------------------------------------------------- keys and profiles
keypair() {  # prints "PRIVATE PUBLIC"
  local out priv pub
  out="$("$1" --generate-keys)"
  priv="$(printf '%s\n' "$out" | sed -n 's/^PrivateKey = //p')"
  pub="$(printf '%s\n' "$out" | sed -n 's/^PublicKey = //p')"
  [[ -n "$priv" && -n "$pub" ]] || die "key generation failed"
  printf '%s %s' "$priv" "$pub"
}

# gen_psk prints a random 256-bit preshared key.
gen_psk() {
  local k
  k="$(head -c 32 /dev/urandom | base64 | tr -d '\n')"
  [[ ${#k} == 44 ]] || die "preshared key generation failed"
  printf '%s' "$k"
}

# add_pq_server CONF PSK: turns on post-quantum renewal in a new server
# configuration and gives its one peer (the first device) PSK.
add_pq_server() {
  local tmp="$1.pq"
  if ! (umask 077; awk -v ctl="$SUBNET_PREFIX.1:$PQ_PORT" '{print} /^\[Interface\]$/ && !done {print "ChimeraPQ = true"; print "PQControl = " ctl; done=1}' "$1" > "$tmp"); then
    die "post-quantum configuration failed"
  fi
  printf 'PresharedKey = %s\n' "$2" >> "$tmp"
  mv "$tmp" "$1" || die "post-quantum configuration failed"
}

# ------------------------------------------------------------- obfuscation
# AmneziaWG obfuscation: Jc junk packets of Jmin..Jmax bytes before each
# handshake, S1..S4 bytes of random padding in front of every message (so no
# message keeps WireGuard's fixed sizes, keepalives included), a random header
# from H1..H4 on each message type in place of WireGuard's 1, 2, 3 and 4, and
# header protection: a key shared by the server and its devices masks
# everything after the padding, so every byte on the wire looks random. The
# backend tells the types apart by size and header, so the padded handshake
# sizes differ and the header ranges are disjoint. Header protection takes
# its nonce from the padding, so every S is at least 12. The tunnel MTU drops
# to OBFS_MTU so a full-size packet with the largest S4 still fits a
# 1500-byte path over IPv6.
OBFS_MTU=1380
rand_u32() { od -An -N4 -tu4 /dev/urandom | tr -d ' \n'; }
rand_between() { printf '%s' $(( $1 + $(rand_u32) % ($2 - $1 + 1) )); }

gen_obfuscation() {  # FILE
  local jc jmin jmax s1 s2 s3 s4 key h=() pairs ranges=()
  jc="$(rand_between 3 6)"
  jmin="$(rand_between 40 80)"
  jmax="$(rand_between $((jmin + 150)) $((jmin + 600)))"
  s1="$(rand_between 15 150)"
  while :; do s2="$(rand_between 15 150)"; (( s1 + 148 != s2 + 92 )) && break; done
  while :; do s3="$(rand_between 15 100)"; (( s3 + 64 != s1 + 148 && s3 + 64 != s2 + 92 )) && break; done
  s4="$(rand_between 16 40)"
  key="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
  (( ${#key} == 64 )) || die "obfuscation values could not be generated"
  while :; do
    mapfile -t h < <(for _ in 1 2 3 4 5 6 7 8; do rand_between 5 4294967295; printf '\n'; done | sort -n | uniq)
    (( ${#h[@]} == 8 )) && break
  done
  pairs="$(printf '%s-%s\n' "${h[0]}" "${h[1]}" "${h[2]}" "${h[3]}" "${h[4]}" "${h[5]}" "${h[6]}" "${h[7]}")"
  if command -v shuf >/dev/null; then pairs="$(shuf <<<"$pairs")"; fi
  mapfile -t ranges <<<"$pairs"
  (( ${#ranges[@]} == 4 )) || die "obfuscation values could not be generated"
  (umask 077; printf 'Jc = %s\nJmin = %s\nJmax = %s\nS1 = %s\nS2 = %s\nS3 = %s\nS4 = %s\nH1 = %s\nH2 = %s\nH3 = %s\nH4 = %s\nHeaderProtectionKey = %s\n' \
    "$jc" "$jmin" "$jmax" "$s1" "$s2" "$s3" "$s4" "${ranges[@]}" "$key" > "$1") || die "obfuscation values could not be saved"
}

# add_obfuscation CONF FILE: puts FILE's lines right after [Interface] and
# lowers the tunnel MTU to OBFS_MTU.
add_obfuscation() {
  local tmp="$1.obfs"
  if ! (umask 077; awk -v f="$2" -v mtu="$OBFS_MTU" '/^MTU = [0-9]+$/ {print "MTU = " mtu; next} {print} /^\[Interface\]$/ && !d {while((getline l < f)>0) print l; d=1}' "$1" > "$tmp"); then
    die "obfuscation configuration failed"
  fi
  mv "$tmp" "$1" || die "obfuscation configuration failed"
}

# has_awg_settings FILE: whether FILE already sets any AmneziaWG value.
has_awg_settings() { grep -qiE '^(Jc|Jmin|Jmax|S[1-4]|H[1-4]|HeaderProtectionKey) *=' "$1"; }

write_client_profile() {  # NAME PRIVATE ADDRESS SERVER_PUB POOL PSK PQ(0|1) [AUTOPILOT_LINES_FILE]
  local name="$1" priv="$2" addr="$3" server_pub="$4" pool="$5" psk="$6" pq="$7" ap="${8:-}" file="$CLIENT_DIR/$1.conf"
  (umask 077; : > "$file.tmp")
  {
    printf '# Chimera client profile "%s" for %s\n' "$name" "$ENDPOINT"
    printf '# Import it in the Chimera app (Servers > Add server), then press ON.\n'
    printf '# It contains this device'"'"'s private key: keep it private.\n'
    if [[ -f "$OBFS_FILE" ]]; then
      printf '[Interface]\nPrivateKey = %s\nAddress = %s/24\nMTU = %s\n' "$priv" "$addr" "$OBFS_MTU"
      cat "$OBFS_FILE"
    else
      printf '[Interface]\nPrivateKey = %s\nAddress = %s/24\nMTU = 1420\n' "$priv" "$addr"
    fi
    (( FULL_TUNNEL )) && printf 'DNS = %s\n' "$TUNNEL_DNS"
    (( pq )) && printf 'ChimeraPQ = true\nPQControl = %s.1:%s\n' "$SUBNET_PREFIX" "$PQ_PORT"
    if [[ -n "$ap" ]]; then
      grep -v '^#' "$ap"
      printf 'AutopilotQUIC = %s\nAutopilotHTTP3 = %s\nAutopilotTLS = %s\n' \
        "$(host_port "$ENDPOINT" "$AP_QUIC_PORT")" "$(host_port "$ENDPOINT" "$AP_HTTP3_PORT")" "$(host_port "$ENDPOINT" "$AP_TLS_PORT")"
    fi
    printf '\n'
    printf '[Peer]\nPublicKey = %s\nPresharedKey = %s\nEndpoint = %s\n' "$server_pub" "$psk" "$(host_port "$ENDPOINT" "$PORT")"
    [[ -n "$pool" ]] && printf 'EndpointPool = %s\n' "$pool"
    if (( FULL_TUNNEL )); then
      printf 'AllowedIPs = 0.0.0.0/0\n'
    else
      printf 'AllowedIPs = %s.1/32\n' "$SUBNET_PREFIX"
    fi
    printf 'PersistentKeepalive = 25\n'
  } > "$file.tmp"
  chmod 0600 "$file.tmp"
  mv "$file.tmp" "$file"
}

print_client() {
  local file="$CLIENT_DIR/$1.conf"
  [[ -f "$file" ]] || die "no client named $1"
  printf '\n----- Chimera profile: %s -----\n' "$1"
  grep -v '^#' "$file" | sed '/^$/N;/^\n$/D'
  printf -- '----- end of profile -----\n'
  if command -v qrencode >/dev/null; then
    say "Scan with a phone, or copy the text above:"
    grep -v '^#' "$file" | qrencode -t ansiutf8
  fi
  say "Saved at $file (private, root only)."
}

# ---------------------------------------------------------------- autopilot
# Autopilot needs a literal IPv4 endpoint (the carriers dial addresses).
autopilot_possible() { [[ "$ENDPOINT" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; }

# issue_autopilot_client BIN OUT_FILE: device certificate lines; records its pin.
issue_autopilot_client() {
  (umask 077; "$1" --autopilot-client "$AUTOPILOT_DIR" > "$2") || die "Autopilot certificate issue failed"
  local pin
  pin="$(sed -n 's/^# autopilot-pin //p' "$2")"
  [[ "$pin" =~ ^[0-9a-f]{64}$ ]] || die "Autopilot certificate pin missing"
  printf '%s\n' "$pin" >> "$AUTOPILOT_DIR/pins"
}

# with_autopilot_block BIN CONF: rewrites CONF with the server's Autopilot
# block (regenerated from $AUTOPILOT_DIR) at the end of [Interface].
with_autopilot_block() {
  local bin="$1" conf="$2" block pins site=()
  block="$(mktemp "$CONFIG_DIR/.autopilot.XXXXXX")"
  pins="$(paste -sd, "$AUTOPILOT_DIR/pins")"
  [[ -f "$AUTOPILOT_DIR/site.der" ]] && site=(--autopilot-site-dir "$SITE_DIR")
  {
    printf 'ChimeraAutopilot = on\n'
    "$bin" --autopilot-init "$AUTOPILOT_DIR" "${site[@]}"
    printf 'AutopilotClientPins = %s\nAutopilotQUIC = 0.0.0.0:%s\nAutopilotHTTP3 = 0.0.0.0:%s\nAutopilotTLS = 0.0.0.0:%s\n\n' \
      "$pins" "$AP_QUIC_PORT" "$AP_HTTP3_PORT" "$AP_TLS_PORT"
  } > "$block"
  without_autopilot_block "$conf" "$conf.ap"
  awk -v f="$block" 'BEGIN{d=0} /^\[Peer\]/ && !d {while((getline l < f)>0) print l; d=1} {print}' "$conf.ap" > "$conf.tmp"
  rm -f "$block" "$conf.ap"
  chmod 0600 "$conf.tmp"
  mv "$conf.tmp" "$conf"
}

# without_autopilot_block CONF OUT: the configuration minus Autopilot lines
# (the peer enrolment tool only accepts ordinary configurations).
without_autopilot_block() {
  (umask 077; grep -Ev '^(ChimeraAutopilot|Autopilot[A-Za-z0-9]*) *=' "$1" | cat -s > "$2")
}

# ---------------------------------------------------------------- firewall
write_firewall() {  # SPARES
  local spares="$1" ports="$PORT" p
  for p in $spares; do ports+=", $p"; done
  {
    printf '# Chimera setup firewall: opens the tunnel ports and redirects spare ports.\n'
    printf '# Loaded by chimera-server.service (drop-in); removed when it stops.\n'
    printf 'add table inet %s\ndelete table inet %s\n' "$TABLE" "$TABLE"
    printf 'table inet %s {\n' "$TABLE"
    printf '\tchain input {\n\t\ttype filter hook input priority -10; policy accept;\n'
    if (( AUTOPILOT )); then
      printf '\t\tudp dport { %s, %s, %s } accept\n' "$ports" "$AP_QUIC_PORT" "$AP_HTTP3_PORT"
      printf '\t\ttcp dport %s accept\n\t}\n' "$AP_TLS_PORT"
    else
      printf '\t\tudp dport { %s } accept\n\t}\n' "$ports"
    fi
    if [[ -n "$spares" ]]; then
      printf '\tchain prerouting {\n\t\ttype nat hook prerouting priority dstnat; policy accept;\n'
      printf '\t\tudp dport { %s } redirect to :%s\n\t}\n' "${spares// /, }" "$PORT"
    fi
    printf '}\n'
  } > "$FIREWALL_NFT"
  chmod 0644 "$FIREWALL_NFT"
  if [[ -z "$ROOT" ]]; then
    "$NFT" -c -f "$FIREWALL_NFT" || die "the generated firewall rules were rejected by nft"
  fi
}

autopilot_udp_ports() { if (( AUTOPILOT )); then printf '%s %s' "$AP_QUIC_PORT" "$AP_HTTP3_PORT"; fi; }

open_host_firewalls() {  # ufw / firewalld front-ends, when active
  local p
  if command -v ufw >/dev/null && [[ "$(ufw status 2>/dev/null)" == *'Status: active'* ]]; then
    for p in $PORT $1 $(autopilot_udp_ports); do ufw allow "$p/udp" comment chimera >/dev/null; done
    (( AUTOPILOT )) && ufw allow "$AP_TLS_PORT/tcp" comment chimera >/dev/null
    say "  ufw: allowed UDP $PORT $1 $(autopilot_udp_ports)$( (( AUTOPILOT )) && echo " and TCP $AP_TLS_PORT")"
  fi
  if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
    for p in $PORT $1 $(autopilot_udp_ports); do firewall-cmd -q --permanent --add-port="$p/udp"; done
    (( AUTOPILOT )) && firewall-cmd -q --permanent --add-port="$AP_TLS_PORT/tcp"
    firewall-cmd -q --reload
    say "  firewalld: allowed UDP $PORT $1 $(autopilot_udp_ports)$( (( AUTOPILOT )) && echo " and TCP $AP_TLS_PORT")"
  fi
}

# ---------------------------------------------------------------- service
write_unit() {
  install -d -m 0755 "$(dirname "$UNIT")" "$DROPIN_DIR"
  if [[ -f "$HERE/chimera-server.service" ]]; then
    install -m 0644 "$HERE/chimera-server.service" "$UNIT"
  else
    die "chimera-server.service must be next to this script"
  fi
  {
    printf '# Written by chimera-setup.sh\n[Service]\n'
    if (( FIREWALL )); then
      printf 'ExecStartPre=+%s -f /etc/chimera/firewall.nft\n' "$(command -v "$NFT" || echo /usr/sbin/nft)"
      printf 'ExecStopPost=+-%s delete table inet %s\n' "$(command -v "$NFT" || echo /usr/sbin/nft)" "$TABLE"
    fi
    if (( FULL_TUNNEL )); then
      # Internet gateway: the server turns on IPv4 forwarding while it runs
      # (and restores the previous value when it stops), so it needs write
      # access to that one kernel setting. An explicit egress makes a failed
      # gateway stop the service instead of silently running split.
      printf 'ProtectKernelTunables=false\n'
      # After a crash (not a normal stop) the server's own gateway table can
      # be left behind, and the server then refuses to start until it is
      # gone. Nothing else owns that table, so clear it before each start.
      printf 'ExecStartPre=+-%s delete table inet chimera_ordinary_gateway\n' "$(command -v "$NFT" || echo /usr/sbin/nft)"
      printf 'ExecStart=\n'
      # --endurance-probe answers the app's 24-hour test, inside the tunnel only.
      printf 'ExecStart=/usr/local/sbin/chimera-server --config /etc/chimera/server.conf --interface chimera0 --gateway %s --endurance-probe\n' "$EGRESS"
    fi
  } > "$DROPIN"
  chmod 0644 "$DROPIN"
}

start_service() {
  step "Starting the Chimera service"
  "$SYSTEMCTL" daemon-reload
  "$SYSTEMCTL" enable --now chimera-server.service >/dev/null 2>&1 || true
  if [[ -z "$ROOT" ]]; then
    for _ in 1 2 3 4 5 6 7 8 9 10; do
      "$SYSTEMCTL" is-active --quiet chimera-server.service && break
      sleep 1
    done
    "$SYSTEMCTL" is-active --quiet chimera-server.service ||
      die "the service did not start; see: journalctl -u chimera-server -n 50"
    say "chimera-server is running ($(ip -brief addr show chimera0 2>/dev/null | awk '{print $1, $3}'))"
    if (( AUTOPILOT )); then check_tls_port; fi
  fi
}

# The server keeps trying a busy port for a few seconds. If another program
# still has it, the VPN works but cannot get through networks that block it.
check_tls_port() {
  command -v ss >/dev/null || return 0
  local holder=""
  for _ in $(seq 20); do
    holder="$(ss -Hltnp "sport = :$AP_TLS_PORT" 2>/dev/null || true)"
    [[ "$holder" == *chimera-server* ]] && return 0
    sleep 1
  done
  say ""
  say "WARNING: TCP port $AP_TLS_PORT is not available to Chimera."
  [[ -z "$holder" ]] || say "  In use by: $(sed -n 's/.*users:(("\([^"]*\)".*/\1/p' <<<"$holder" | sort -u | paste -sd, -)"
  say "  The VPN works, but not on networks that block normal VPN traffic."
  say "  Stop the other program (often a web server), then run:"
  say "    sudo systemctl restart chimera-server"
}

# ---------------------------------------------------------------- commands
cmd_install() {
  need_root "$@"
  local spares_given=0 address
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --port) PORT="$2"; shift 2;;
      --spare-ports) SPARE_PORTS="$2"; spares_given=1; shift 2;;
      --extra-addresses) EXTRA_ADDRESSES="$2"; shift 2;;
      --endpoint) ENDPOINT="$2"; shift 2;;
      --client) CLIENT="$2"; shift 2;;
      --binary) BINARY="$2"; shift 2;;
      --no-firewall) FIREWALL=0; shift;;
      --split-tunnel) FULL_TUNNEL=0; shift;;
      --no-autopilot) AUTOPILOT=0; shift;;
      --no-disguise) DISGUISE=0; shift;;
      --no-obfuscation) OBFUSCATION=0; shift;;
      --domain) DOMAIN="${2,,}"; shift 2;;
      --site-dir) SITE_DIR="$2"; shift 2;;
      *) die "unknown option $1";;
    esac
  done
  valid_name "$CLIENT" || die "client name: letters, digits, - and _ only"
  [[ -z "$DOMAIN" ]] || valid_host "$DOMAIN" || die "--domain must be a domain name"
  [[ "$SITE_DIR" == /* ]] || die "--site-dir must be an absolute path"
  (( spares_given )) || SPARE_PORTS="$(default_spare_ports)"
  preflight
  detect_addresses
  for address in $EXTRA_ADDRESSES; do check_extra_address "$address"; done
  [[ -z "$EXTRA_ADDRESSES" || "$ENDPOINT" =~ ^[0-9.]+$ ]] || die "extra addresses need an IPv4 --endpoint"
  (( $(wc -w <<<"$EXTRA_ADDRESSES") <= 2 )) || die "at most two extra addresses"
  if (( AUTOPILOT )) && ! autopilot_possible; then
    say "Autopilot needs a literal IPv4 endpoint; $ENDPOINT is not one, so it stays off."
    AUTOPILOT=0
  fi
  local spares="" keys cpriv cpub cpsk out spub pool
  (( FIREWALL )) && spares="$(usable_spare_ports)"
  STAGE="$(mktemp -d)"
  trap 'rm -rf -- "$STAGE"' EXIT
  local stage="$STAGE"
  find_binary "$stage"

  step "Creating keys and configuration"
  keys="$(keypair "$stage/chimera-server")"
  cpriv="${keys%% *}"; cpub="${keys##* }"
  out="$("$stage/chimera-server" --config "$stage/server.conf" --init-direct-config --client-public-key "$cpub")"
  spub="$(printf '%s\n' "$out" | sed -n 's/^Server public key: //p')"
  [[ -n "$spub" ]] || die "server configuration was not created"
  if [[ "$PORT" != 51820 ]]; then
    sed -i "s/^ListenPort = 51820$/ListenPort = $PORT/" "$stage/server.conf"
  fi
  cpsk="$(gen_psk)"
  add_pq_server "$stage/server.conf" "$cpsk"
  if (( OBFUSCATION )); then
    gen_obfuscation "$stage/obfuscation.conf"
    add_obfuscation "$stage/server.conf" "$stage/obfuscation.conf"
  fi
  "$stage/chimera-server" --config "$stage/server.conf" --check >/dev/null || die "generated configuration failed its check"

  install -d -m 0700 "$CONFIG_DIR" "$CLIENT_DIR"
  install -D -m 0755 "$stage/chimera-server" "$BIN"
  if (( OBFUSCATION )); then install -m 0600 "$stage/obfuscation.conf" "$OBFS_FILE"; fi
  local aplines=""
  if (( AUTOPILOT )); then
    step "Creating Chimera Autopilot certificates"
    rm -rf -- "$AUTOPILOT_DIR"
    local disguise=()
    if (( DISGUISE )); then
      disguise=(--autopilot-site-name "$(site_name)" --autopilot-endpoint "$ENDPOINT")
      [[ -n "$DOMAIN" ]] && disguise+=(--autopilot-domain "$DOMAIN")
    fi
    "$stage/chimera-server" --autopilot-init "$AUTOPILOT_DIR" "${disguise[@]}" > /dev/null || die "Autopilot CA creation failed"
    : > "$AUTOPILOT_DIR/pins"; chmod 0600 "$AUTOPILOT_DIR/pins"
    aplines="$stage/autopilot-client"
    issue_autopilot_client "$stage/chimera-server" "$aplines"
    with_autopilot_block "$stage/chimera-server" "$stage/server.conf"
    "$stage/chimera-server" --config "$stage/server.conf" --check >/dev/null || die "Autopilot configuration failed its check"
  fi
  install -m 0600 "$stage/server.conf" "$SERVER_CONF"
  pool="$(endpoint_pool "$spares")"
  write_client_profile "$CLIENT" "$cpriv" "$SUBNET_PREFIX.2" "$spub" "$pool" "$cpsk" 1 "$aplines"
  (umask 077; : > "$SETUP_ENV")
  printf 'ENDPOINT=%q\nPORT=%q\nSPARES=%q\nPUBLIC_V4=%q\nPUBLIC_V6=%q\nSERVER_PUBLIC_KEY=%q\nFIREWALL=%q\nFULL_TUNNEL=%q\nEGRESS=%q\nAUTOPILOT=%q\nSITE_DIR=%q\nEXTRA_ADDRESSES=%q\n' \
    "$ENDPOINT" "$PORT" "$spares" "$PUBLIC_V4" "$PUBLIC_V6" "$spub" "$FIREWALL" "$FULL_TUNNEL" "$EGRESS" "$AUTOPILOT" "$SITE_DIR" "$EXTRA_ADDRESSES" > "$SETUP_ENV"
  say "server key: $spub"

  if (( FIREWALL )); then
    step "Opening UDP $PORT${spares:+ and spare ports $spares}$( (( AUTOPILOT )) && echo ", Autopilot UDP $AP_QUIC_PORT $AP_HTTP3_PORT and TCP $AP_TLS_PORT")"
    write_firewall "$spares"
    [[ -z "$ROOT" ]] && open_host_firewalls "$spares"
  fi
  write_unit
  start_service

  print_client "$CLIENT"
  cat <<EOF

Done. On your computer: open Chimera, go to Servers, add this profile, press ON.
$(if (( FULL_TUNNEL )); then echo "All internet traffic and DNS will go through this server; if the tunnel drops,"; echo "the app's kill switch blocks traffic instead of leaking it."; fi)
$(if (( AUTOPILOT )); then echo "Autopilot is on: where plain VPN traffic is blocked, the app moves to QUIC,"; echo "HTTP/3 or padded TLS on port 443 by itself, and remembers it for that network."; fi)
$(if (( AUTOPILOT && DISGUISE )); then echo "To anyone else, ports 443 and 8443 are an ordinary website: https://${DOMAIN:-$ENDPOINT}/"; echo "(its pages are in $SITE_DIR; replace them with your own if you like)."; fi)
$(if (( OBFUSCATION )); then echo "AmneziaWG obfuscation is on: the direct UDP traffic does not look like WireGuard."; fi)
Add more devices with:  sudo bash $0 add-client laptop
If your provider has its own firewall (security groups / cloud firewall),
allow UDP $PORT${spares:+ and $spares}$( (( AUTOPILOT )) && echo ", UDP $AP_QUIC_PORT, UDP $AP_HTTP3_PORT and TCP $AP_TLS_PORT") there too.
EOF
}

next_client_address() {
  local used n
  used="$(grep -h '^Address = ' "$CLIENT_DIR"/*.conf 2>/dev/null | sed "s#^Address = $SUBNET_PREFIX\.\([0-9]*\)/.*#\1#")"
  for n in $(seq 2 254); do
    grep -qx "$n" <<<"$used" || { printf '%s.%s' "$SUBNET_PREFIX" "$n"; return; }
  done
  die "no free client addresses left"
}

cmd_add_client() {
  need_root "$@"
  local name="${1:-}"
  valid_name "$name" || die "usage: $0 add-client NAME (letters, digits, - and _)"
  [[ -f "$SERVER_CONF" && -f "$SETUP_ENV" ]] || die "Chimera is not installed by this script here"
  [[ ! -e "$CLIENT_DIR/$name.conf" ]] || die "a client named $name already exists"
  # shellcheck disable=SC1090
  source "$SETUP_ENV"
  : "${SPARES=}" "${SERVER_PUBLIC_KEY:?}"
  FULL_TUNNEL="${FULL_TUNNEL:-0}"
  AUTOPILOT="${AUTOPILOT:-0}"
  SITE_DIR="${SITE_DIR:-$CONFIG_DIR/site}"
  local keys cpriv cpub cpsk pq=0 addr next plain aplines=""
  keys="$(keypair "$BIN")"; cpriv="${keys%% *}"; cpub="${keys##* }"
  addr="$(next_client_address)"
  next="$CONFIG_DIR/server.conf.next"
  plain="$CONFIG_DIR/server.conf.plain"
  rm -f "$next" "$plain"
  without_autopilot_block "$SERVER_CONF" "$plain"
  "$BIN" ordinary-add --config "$(cd "$CONFIG_DIR" && pwd)/server.conf.plain" --output "$(cd "$CONFIG_DIR" && pwd)/server.conf.next" --peer "$cpub@$addr" >/dev/null ||
    { rm -f "$plain"; die "the server refused the new client"; }
  rm -f "$plain"
  # ordinary-add appended the new device's [Peer] last: give it its own key.
  cpsk="$(gen_psk)"
  printf 'PresharedKey = %s\n' "$cpsk" >> "$next"
  grep -qx 'ChimeraPQ = true' "$SERVER_CONF" && pq=1
  if (( AUTOPILOT )); then
    cp -p "$AUTOPILOT_DIR/pins" "$AUTOPILOT_DIR/pins.previous"
    aplines="$(mktemp "$CONFIG_DIR/.client-autopilot.XXXXXX")"
    issue_autopilot_client "$BIN" "$aplines"
    with_autopilot_block "$BIN" "$next"
  fi
  "$BIN" --config "$next" --check >/dev/null || {
    rm -f "$next" "$aplines"
    if (( AUTOPILOT )); then mv "$AUTOPILOT_DIR/pins.previous" "$AUTOPILOT_DIR/pins"; fi
    die "the new configuration failed its check"
  }
  cp -p "$SERVER_CONF" "$SERVER_CONF.previous"
  mv "$next" "$SERVER_CONF"
  write_client_profile "$name" "$cpriv" "$addr" "$SERVER_PUBLIC_KEY" "$(endpoint_pool "$SPARES")" "$cpsk" "$pq" "$aplines"
  [[ -n "$aplines" ]] && rm -f "$aplines"
  if [[ -z "$ROOT" ]] && "$SYSTEMCTL" is-active --quiet chimera-server.service; then
    step "Restarting the service to enrol $name (connected devices reconnect within seconds)"
    if ! "$SYSTEMCTL" restart chimera-server.service; then
      mv "$SERVER_CONF.previous" "$SERVER_CONF"; rm -f "$CLIENT_DIR/$name.conf"
      "$SYSTEMCTL" restart chimera-server.service || true
      die "restart failed; the previous configuration was restored"
    fi
  fi
  print_client "$name"
}

# add-address: another public IPv4 address of this server. The service already
# listens on every address; only the device profiles have to name it.
cmd_add_address() {
  need_root "$@"
  [[ -f "$SERVER_CONF" && -f "$SETUP_ENV" ]] || die "Chimera is not installed by this script here"
  # shellcheck disable=SC1090
  source "$SETUP_ENV"
  local ip="${1:-}" f pool
  check_extra_address "$ip"
  [[ "$ENDPOINT" =~ ^[0-9.]+$ ]] || die "extra addresses need an IPv4 endpoint"
  [[ " $EXTRA_ADDRESSES " != *" $ip "* ]] || die "$ip was already added"
  if [[ -z "$ROOT" ]] && [[ "$(ip -4 -o addr show 2>/dev/null)" != *" $ip/"* ]]; then
    say "Note: $ip is not on this machine's own interfaces. That is normal at"
    say "providers that translate addresses; otherwise add it to the server first."
  fi
  EXTRA_ADDRESSES="${EXTRA_ADDRESSES:+$EXTRA_ADDRESSES }$ip"
  (( $(wc -w <<<"$EXTRA_ADDRESSES") <= 2 )) || die "at most two extra addresses"
  FULL_TUNNEL="${FULL_TUNNEL:-0}"
  pool="$(endpoint_pool "${SPARES:-}")"
  for f in "$CLIENT_DIR"/*.conf; do
    [[ -e "$f" ]] || continue
    (umask 077; awk -v p="$pool" '/^EndpointPool = /{next} {print} /^Endpoint = /{print "EndpointPool = " p}' "$f" > "$f.next")
    "$BIN" --config "$f.next" --check >/dev/null || { rm -f "$CLIENT_DIR"/*.conf.next; die "the updated profile $(basename "$f") failed its check"; }
  done
  for f in "$CLIENT_DIR"/*.conf.next; do [[ -e "$f" ]] && mv "$f" "${f%.next}"; done
  sed -i '/^EXTRA_ADDRESSES=/d' "$SETUP_ENV"
  printf 'EXTRA_ADDRESSES=%q\n' "$EXTRA_ADDRESSES" >> "$SETUP_ENV"
  say "Added $ip. The server keeps running; nothing was restarted."
  say "Import each device's updated profile into the app again: sudo bash $0 show-client NAME"
}

cmd_show_client() {
  need_root "$@"
  valid_name "${1:-}" || die "usage: $0 show-client NAME"
  print_client "$1"
}

# enable-disguise: an install from before the website disguise (or with
# --no-disguise) gets it in place. The device certificates stay valid; each
# saved device profile gains the website certificate and the new server
# name, and has to be imported into the app again.
cmd_enable_disguise() {
  need_root "$@"
  [[ -f "$SERVER_CONF" && -f "$SETUP_ENV" ]] || die "Chimera is not installed by this script here"
  # shellcheck disable=SC1090
  source "$SETUP_ENV"
  [[ "${AUTOPILOT:-0}" == 1 ]] || die "the website disguise needs Autopilot (reinstall without --no-autopilot)"
  [[ ! -f "$AUTOPILOT_DIR/site.der" ]] || die "the website disguise is already on"
  FULL_TUNNEL="${FULL_TUNNEL:-0}"
  SITE_DIR="$CONFIG_DIR/site"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --domain) DOMAIN="${2,,}"; shift 2;;
      --site-dir) SITE_DIR="$2"; shift 2;;
      *) die "unknown option $1";;
    esac
  done
  [[ -z "$DOMAIN" ]] || valid_host "$DOMAIN" || die "--domain must be a domain name"
  [[ "$SITE_DIR" == /* ]] || die "--site-dir must be an absolute path"
  step "Turning on the website disguise"
  local args=(--autopilot-site-name "$(site_name)" --autopilot-endpoint "$ENDPOINT") next f site addr
  [[ -n "$DOMAIN" ]] && args+=(--autopilot-domain "$DOMAIN")
  undo() {
    rm -f "$AUTOPILOT_DIR/site.der" "$AUTOPILOT_DIR/site.key" "$AUTOPILOT_DIR/site-address" "$CONFIG_DIR/server.conf.next" "$CLIENT_DIR"/*.conf.next
    die "$1"
  }
  "$BIN" --autopilot-init "$AUTOPILOT_DIR" "${args[@]}" > /dev/null || undo "the website certificate could not be created"
  next="$CONFIG_DIR/server.conf.next"
  cp -p "$SERVER_CONF" "$next"
  with_autopilot_block "$BIN" "$next"
  "$BIN" --config "$next" --check >/dev/null || undo "the new server configuration failed its check"
  site="$(base64 -w0 < "$AUTOPILOT_DIR/site.der")"
  addr="$(tr -d '\n' < "$AUTOPILOT_DIR/site-address")"
  for f in "$CLIENT_DIR"/*.conf; do
    if [[ ! -e "$f" ]] || ! grep -qx 'ChimeraAutopilot = on' "$f"; then continue; fi
    (umask 077; awk -v a="$addr" -v s="$site" '
      /^AutopilotServerName = / { print "AutopilotServerName = " a; next }
      /^AutopilotSite = / { next }
      { print }
      /^AutopilotCA = / { print "AutopilotSite = " s }' "$f" > "$f.next")
    "$BIN" --config "$f.next" --check >/dev/null || undo "the updated profile $(basename "$f") failed its check"
  done
  cp -p "$SERVER_CONF" "$SERVER_CONF.previous"
  mv "$next" "$SERVER_CONF"
  for f in "$CLIENT_DIR"/*.conf.next; do [[ -e "$f" ]] && mv "$f" "${f%.next}"; done
  if grep -q '^SITE_DIR=' "$SETUP_ENV"; then sed -i '/^SITE_DIR=/d' "$SETUP_ENV"; fi
  printf 'SITE_DIR=%q\n' "$SITE_DIR" >> "$SETUP_ENV"
  if [[ -z "$ROOT" ]] && "$SYSTEMCTL" is-active --quiet chimera-server.service; then
    step "Restarting the service"
    if ! "$SYSTEMCTL" restart chimera-server.service; then
      mv "$SERVER_CONF.previous" "$SERVER_CONF"
      "$SYSTEMCTL" restart chimera-server.service || true
      die "restart failed; the previous server configuration was restored (device profiles were already updated: run enable-disguise again after fixing the cause)"
    fi
  fi
  say "To anyone else, ports 443 and 8443 are now an ordinary website: https://${DOMAIN:-$ENDPOINT}/"
  say "Import each device's updated profile into the app again: sudo bash $0 show-client NAME"
}

# enable-obfuscation: an install from before AmneziaWG obfuscation (or with
# --no-obfuscation) gets it. The server and every saved device profile get
# the same new values; a device can connect again once its updated profile is
# imported into the app.
cmd_enable_obfuscation() {
  need_root "$@"
  [[ -f "$SERVER_CONF" && -f "$SETUP_ENV" ]] || die "Chimera is not installed by this script here"
  [[ ! -f "$OBFS_FILE" ]] || die "AmneziaWG obfuscation is already on"
  ! has_awg_settings "$SERVER_CONF" || die "server.conf already has AmneziaWG settings; remove them first"
  step "Turning on AmneziaWG obfuscation"
  local next="$CONFIG_DIR/server.conf.next" new="$CONFIG_DIR/obfuscation.conf.next" f
  undo() { rm -f "$next" "$new" "$CLIENT_DIR"/*.conf.next; die "$1"; }
  gen_obfuscation "$new"
  cp -p "$SERVER_CONF" "$next"
  add_obfuscation "$next" "$new"
  "$BIN" --config "$next" --check >/dev/null || undo "the new server configuration failed its check"
  for f in "$CLIENT_DIR"/*.conf; do
    [[ -e "$f" ]] || continue
    ! has_awg_settings "$f" || undo "$(basename "$f") already has AmneziaWG settings; remove them first"
    cp -p "$f" "$f.next"
    add_obfuscation "$f.next" "$new"
    "$BIN" --config "$f.next" --check >/dev/null || undo "the updated profile $(basename "$f") failed its check"
  done
  mv "$new" "$OBFS_FILE"
  cp -p "$SERVER_CONF" "$SERVER_CONF.previous"
  mv "$next" "$SERVER_CONF"
  for f in "$CLIENT_DIR"/*.conf.next; do [[ -e "$f" ]] && mv "$f" "${f%.next}"; done
  if [[ -z "$ROOT" ]] && "$SYSTEMCTL" is-active --quiet chimera-server.service; then
    step "Restarting the service"
    if ! "$SYSTEMCTL" restart chimera-server.service; then
      mv "$SERVER_CONF.previous" "$SERVER_CONF"
      "$SYSTEMCTL" restart chimera-server.service || true
      die "restart failed; the previous server configuration was restored (device profiles were already updated: run enable-obfuscation again after fixing the cause)"
    fi
  fi
  say "AmneziaWG obfuscation is on. Devices with an old profile can no longer connect:"
  say "import each device's updated profile into the app again: sudo bash $0 show-client NAME"
}

cmd_status() {
  need_root "$@"
  [[ -f "$SETUP_ENV" ]] || die "Chimera is not installed by this script here"
  # shellcheck disable=SC1090
  source "$SETUP_ENV"
  say "Endpoint:     $(host_port "$ENDPOINT" "$PORT")"
  say "Spare ports:  ${SPARES:-none}${PUBLIC_V6:+   IPv6: $PUBLIC_V6}"
  if [[ "${FULL_TUNNEL:-0}" == 1 ]]; then say "Mode:         full tunnel (internet via ${EGRESS:-?}, VPN DNS $TUNNEL_DNS)"; else say "Mode:         split tunnel"; fi
  if [[ "${AUTOPILOT:-0}" == 1 ]]; then say "Autopilot:    on (QUIC UDP $AP_QUIC_PORT, HTTP/3 UDP $AP_HTTP3_PORT, TLS TCP $AP_TLS_PORT; $(wc -l < "$AUTOPILOT_DIR/pins") device certificate(s))"; else say "Autopilot:    off"; fi
  if grep -qx 'ChimeraPQ = true' "$SERVER_CONF" 2>/dev/null; then say "Post-quantum: on (ML-KEM-768 + X25519 key renewal inside the tunnel, UDP $PQ_PORT)"; else say "Post-quantum: off (install from before 1.0)"; fi
  if [[ -f "$OBFS_FILE" ]]; then say "Obfuscation:  on (AmneziaWG junk packets, padded handshakes, random headers)"; else say "Obfuscation:  off (turn on: sudo bash $0 enable-obfuscation)"; fi
  if [[ -f "$AUTOPILOT_DIR/site.der" ]]; then say "Disguise:     on (an ordinary website to anyone else; pages in ${SITE_DIR:-$CONFIG_DIR/site})"; elif [[ "${AUTOPILOT:-0}" == 1 ]]; then say "Disguise:     off"; fi
  say "Service:      $("$SYSTEMCTL" is-active chimera-server.service 2>/dev/null || true)"
  if (( FIREWALL )) && [[ -z "$ROOT" ]]; then
    if "$NFT" list table inet "$TABLE" >/dev/null 2>&1; then say "Firewall:     table inet $TABLE loaded"; else say "Firewall:     not loaded (service stopped?)"; fi
  fi
  local f names=""
  for f in "$CLIENT_DIR"/*.conf; do [[ -e "$f" ]] && names+="$(basename "$f" .conf) "; done
  say "Clients:      ${names:-none}"
}

cmd_uninstall() {
  need_root "$@"
  local purge=0
  [[ "${1:-}" == --purge ]] && purge=1
  step "Removing Chimera"
  "$SYSTEMCTL" disable --now chimera-server.service >/dev/null 2>&1 || true
  if [[ -z "$ROOT" ]] && command -v "$NFT" >/dev/null; then "$NFT" delete table inet "$TABLE" 2>/dev/null || true; fi
  if [[ -f "$SETUP_ENV" && -z "$ROOT" ]]; then
    # shellcheck disable=SC1090
    source "$SETUP_ENV"
    local p
    AUTOPILOT="${AUTOPILOT:-0}"
    if command -v ufw >/dev/null; then
      for p in $PORT $SPARES $(autopilot_udp_ports); do ufw delete allow "$p/udp" >/dev/null 2>&1 || true; done
      if (( AUTOPILOT )); then ufw delete allow "$AP_TLS_PORT/tcp" >/dev/null 2>&1 || true; fi
    fi
    if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
      for p in $PORT $SPARES $(autopilot_udp_ports); do firewall-cmd -q --permanent --remove-port="$p/udp" || true; done
      if (( AUTOPILOT )); then firewall-cmd -q --permanent --remove-port="$AP_TLS_PORT/tcp" || true; fi
      firewall-cmd -q --reload || true
    fi
  fi
  rm -f "$DROPIN" "$UNIT" "$BIN"
  rmdir "$DROPIN_DIR" 2>/dev/null || true
  "$SYSTEMCTL" daemon-reload 2>/dev/null || true
  if (( purge )); then
    rm -rf -- "$CONFIG_DIR"
    say "Removed the service, binary, firewall rules, configuration and all keys."
  else
    rm -f "$FIREWALL_NFT"
    say "Removed the service, binary and firewall rules. Keys and profiles kept in $CONFIG_DIR (use --purge to delete)."
  fi
}

case "${1:-install}" in
  install) shift || true; cmd_install "$@";;
  -h|--help|help) sed -n '3,32p' "$0" | sed 's/^# \{0,1\}//';;
  --*) cmd_install "$@";;
  add-client) shift; cmd_add_client "$@";;
  add-address) shift; cmd_add_address "$@";;
  show-client) shift; cmd_show_client "$@";;
  status) shift; cmd_status "$@";;
  enable-disguise) shift; cmd_enable_disguise "$@";;
  enable-obfuscation) shift; cmd_enable_obfuscation "$@";;
  uninstall) shift; cmd_uninstall "$@";;
  *) die "unknown command $1 (install, add-client, add-address, show-client, status, enable-disguise, enable-obfuscation, uninstall)";;
esac
