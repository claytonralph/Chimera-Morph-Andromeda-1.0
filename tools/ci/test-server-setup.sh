#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Exercises deploy/linux/chimera-setup.sh against a scratch root with a
# freshly built chimera-server: install, add-client, status, repeat guards,
# uninstall and purge. No systemd, firewall or network changes are made.
set -euo pipefail
cd "$(dirname "$0")/../.."
scratch="$(mktemp -d)"
trap 'rm -rf -- "$scratch"' EXIT
root="$scratch/root"; mkdir "$root"
go build -o "$scratch/chimera-server" ./apps/chimera/cmd/chimera-server
six=2001:db8::7  # the server's own IPv6 address; empty: none
setup() { CHIMERA_RANDOM_PORT=20001 CHIMERA_ROOT="$root" SYSTEMCTL=true CHIMERA_PUBLIC_IPV4=203.0.113.7 CHIMERA_PUBLIC_IPV6="$six" CHIMERA_EGRESS=eth0 bash deploy/linux/chimera-setup.sh "$@"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
mode() { stat -c %a "$1"; }
# awg_lines FILE: the AmneziaWG settings in FILE's [Interface], in order.
awg_lines() { awk '/^\[Peer\]/{exit} /^(Jc|Jmin|Jmax|S[1-4]|H[1-4]|HeaderProtectionKey) = /' "$1"; }
# check_obfuscation FILE...: every file carries exactly the saved values.
check_obfuscation() {
  local f obfs="$root/etc/chimera/obfuscation.conf"
  [[ -f "$obfs" && $(mode "$obfs") == 600 ]] || fail "obfuscation values missing or not private"
  [[ $(wc -l < "$obfs") == 12 ]] || fail "obfuscation values incomplete"
  grep -qE '^HeaderProtectionKey = [0-9a-f]{64}$' "$obfs" || fail "header protection key missing"
  local s
  for s in S1 S2 S3 S4; do
    (( $(awk -v k="$s" '$1 == k {print $3}' "$obfs") >= 12 )) || fail "$s below the header protection nonce"
  done
  (( $(awk '$1 == "S4" {print $3}' "$obfs") <= 40 )) || fail "S4 too large for the MTU"
  for f in "$@"; do
    [[ "$(awg_lines "$f")" == "$(cat "$obfs")" ]] || fail "AmneziaWG settings in $f differ from the saved values"
    grep -qx 'MTU = 1380' "$f" || fail "$f keeps the full MTU with obfuscation"
  done
}

# Every device has the same number in its IPv4 and its IPv6 tunnel address, and
# the server admits exactly these.
check_ipv6() {
  local conf="$root/etc/chimera" net f n
  net="$(sed -n 's/^TUNNEL_V6=//p' "$conf/setup.env")"
  [[ "$net" =~ ^fd[0-9a-f]{2}:[0-9a-f]{4}:[0-9a-f]{4}:1$ ]] || fail "tunnel IPv6 network '$net'"
  grep -qx "Address = 10.203.71.1/24, $net::1/64" "$conf/server.conf" || fail "server IPv6 address"
  for f in "$conf"/clients/*.conf; do
    n="$(sed -n 's#^Address = 10\.203\.71\.\([0-9]*\)/24.*#\1#p' "$f")"
    grep -qx "Address = 10.203.71.$n/24, $net::$(printf %x "$n")/64" "$f" || fail "IPv6 address in $f"
    grep -qx "AllowedIPs = 10.203.71.$n/32, $net::$(printf %x "$n")/128" "$conf/server.conf" || fail "server does not admit the IPv6 address of $f"
    grep -q '^EndpointPool = .*\[2001:db8::7\]:51820' "$f" || fail "no IPv6 address of the server in $f"
  done
  [[ "$(grep -c '^AllowedIPs' "$conf/server.conf")" == "$(find "$conf/clients" -name '*.conf' | wc -l)" ]] || fail "peers and profiles differ"
  if grep -q '^ChimeraAutopilot = on' "$conf/server.conf"; then grep -qx 'AutopilotTLS = \[::\]:443' "$conf/server.conf" || fail "transports do not listen on IPv6"; fi
}

# Split tunnel first: only the server's tunnel address, IPv6 spares offered.
setup --binary "$scratch/chimera-server" --split-tunnel > /dev/null
c1="$root/etc/chimera/clients/client1.conf"
grep -qx 'AllowedIPs = 10.203.71.1/32' "$c1" || fail "split tunnel AllowedIPs"
grep -q '^DNS' "$c1" && fail "split tunnel must not set DNS"
grep -qx 'EndpointPool = 203.0.113.7:4500,203.0.113.7:3478,203.0.113.7:20001,\[2001:db8::7\]:51820,\[2001:db8::7\]:4500,\[2001:db8::7\]:3478,\[2001:db8::7\]:20001' "$c1" || fail "split endpoint pool"
grep -q -- '--gateway' "$root/etc/systemd/system/chimera-server.service.d/10-chimera-setup.conf" && fail "split tunnel must not enable the gateway"
"$scratch/chimera-server" --config "$c1" --check >/dev/null || fail "split client profile rejected"
setup uninstall --purge >/dev/null

# Default: full tunnel.
setup --binary "$scratch/chimera-server" > "$scratch/install.log"
dropin="$root/etc/systemd/system/chimera-server.service.d/10-chimera-setup.conf"
grep -qx 'AllowedIPs = 0.0.0.0/0, ::/0' "$c1" || fail "full tunnel AllowedIPs"
check_ipv6
grep -qx 'DNS = 10.203.71.1' "$c1" || fail "full tunnel DNS"
grep -qx 'ExecStart=/usr/local/sbin/chimera-server --config /etc/chimera/server.conf --interface chimera0 --gateway eth0 --endurance-probe' "$dropin" || fail "gateway ExecStart"
grep -qx 'ExecStart=' "$dropin" || fail "ExecStart reset"
grep -qx 'ProtectKernelTunables=false' "$dropin" || fail "forwarding permission"
grep -q 'delete table inet chimera_ordinary_gateway' "$dropin" || fail "stale gateway cleanup"
[[ -f "$c1" && $(mode "$c1") == 600 ]] || fail "client profile missing or not private"
[[ $(mode "$root/etc/chimera/server.conf") == 600 ]] || fail "server.conf not private"
[[ $(mode "$root/etc/chimera") == 700 ]] || fail "config directory not private"
[[ $(mode "$root/etc/systemd/system/chimera-server.service.d/10-chimera-setup.conf") == 644 ]] || fail "drop-in mode"
grep -qx 'Endpoint = 203.0.113.7:51820' "$c1" || fail "primary endpoint"
grep -qx 'EndpointPool = 203.0.113.7:4500,203.0.113.7:3478,203.0.113.7:20001,\[2001:db8::7\]:51820,\[2001:db8::7\]:4500,\[2001:db8::7\]:3478,\[2001:db8::7\]:20001' "$c1" || fail "full tunnel endpoint pool"
# Autopilot: client transports and credentials, server listeners, firewall.
grep -qx 'ChimeraAutopilot = on' "$c1" || fail "client Autopilot"
grep -qx 'AutopilotQUIC = 203.0.113.7:8443' "$c1" || fail "client QUIC transport"
grep -qx 'AutopilotHTTP3 = 203.0.113.7:443' "$c1" || fail "client HTTP/3 transport"
grep -qx 'AutopilotTLS = 203.0.113.7:443' "$c1" || fail "client TLS transport"
# The website disguise (default): devices name the server by its address
# (so they send no server name) and trust exactly the website certificate.
grep -qx 'AutopilotServerName = 203.0.113.7' "$c1" || fail "client server name"
grep -q '^AutopilotSite = ' "$c1" || fail "client website certificate"
grep -q '^AutopilotSiteKey' "$c1" && fail "website key leaked into a client profile"
grep -q '^AutopilotKey = ' "$c1" || fail "client certificate key"
grep -q 'autopilot-pin' "$c1" && fail "pin comment leaked into the profile"
srv="$root/etc/chimera/server.conf"
grep -qx 'AutopilotQUIC = \[::\]:8443' "$srv" || fail "server QUIC listener"
grep -qx 'AutopilotTLS = \[::\]:443' "$srv" || fail "server TLS listener"
grep -q '^AutopilotSiteKey = ' "$srv" || fail "server website key"
grep -qx "AutopilotSiteDir = $root/etc/chimera/site" "$srv" || fail "server website folder"
[[ -s "$root/etc/chimera/site/index.html" ]] || fail "website not generated"
grep -qi chimera "$root/etc/chimera/site/index.html" && fail "the website names Chimera"
if command -v openssl >/dev/null; then
  subject="$(sed -n 's/^AutopilotSite = //p' "$c1" | base64 -d | openssl x509 -inform der -noout -subject -issuer)"
  grep -qi chimera <<<"$subject" && fail "the website certificate names Chimera: $subject"
  [[ $(grep -c "CN *= *$(sed -n 's/^AutopilotSite = //p' "$c1" | base64 -d | openssl x509 -inform der -noout -subject | sed 's/.*CN *= *//')" <<<"$subject") == 2 ]] || fail "website certificate is not self-signed: $subject"
fi
[[ $(grep -c '^AutopilotClientPins = [0-9a-f]\{64\}$' "$srv") == 1 ]] || fail "server client pin"
awk '/^\[Peer\]/{exit} /^ChimeraAutopilot/{found=1} END{exit !found}' "$srv" || fail "Autopilot block outside [Interface]"
[[ $(stat -c %a "$root/etc/chimera/autopilot") == 700 && $(stat -c %a "$root/etc/chimera/autopilot/ca.key") == 600 ]] || fail "Autopilot CA not private"
grep -q 'udp dport { 51820, 4500, 3478, 20001, 8443, 443 } accept' "$root/etc/chimera/firewall.nft" || fail "Autopilot UDP ports"
grep -q 'tcp dport 443 accept' "$root/etc/chimera/firewall.nft" || fail "Autopilot TCP port"
grep -q 'redirect to :51820' "$root/etc/chimera/firewall.nft" || fail "spare-port redirect"
if command -v nft >/dev/null && nft -c -f "$root/etc/chimera/firewall.nft" 2>/dev/null; then echo "nft accepts the generated rules"; fi
"$scratch/chimera-server" --config "$root/etc/chimera/server.conf" --check >/dev/null || fail "server config check"
grep -q 'PrivateKey' "$scratch/install.log" || fail "profile not printed"
"$scratch/chimera-server" --config "$c1" --check >/dev/null || fail "client profile rejected by the profile parser"
# Post-quantum: one random preshared key per device, the same on both
# sides, and the exchange address inside the tunnel.
if ! grep -qx 'ChimeraPQ = true' "$c1" || ! grep -qx 'PQControl = 10.203.71.1:51831' "$c1"; then fail "client post-quantum settings"; fi
awk '/^\[Peer\]/{exit} /^ChimeraPQ = true$/{a=1} /^PQControl = 10.203.71.1:51831$/{b=1} END{exit !(a&&b)}' "$srv" || fail "server post-quantum settings outside [Interface]"
psk1="$(sed -n 's/^PresharedKey = //p' "$c1")"
[[ ${#psk1} == 44 ]] || fail "client preshared key"
[[ $(grep -c "^PresharedKey = $psk1$" "$srv") == 1 ]] || fail "server and client preshared keys differ"
grep -q "Post-quantum: on" <(setup status) || fail "status post-quantum line"
# AmneziaWG obfuscation: one set of random values, the same on both sides.
check_obfuscation "$srv" "$c1"
grep -q "Obfuscation:  on" <(setup status) || fail "status obfuscation line"
grep -q "does not look like WireGuard" "$scratch/install.log" || fail "install does not mention obfuscation"

setup add-client laptop > "$scratch/add.log"
psk2="$(sed -n 's/^PresharedKey = //p' "$root/etc/chimera/clients/laptop.conf")"
[[ ${#psk2} == 44 && "$psk2" != "$psk1" ]] || fail "second device preshared key not distinct"
if [[ $(grep -c "^PresharedKey = " "$srv") != 2 ]] || ! grep -qx "PresharedKey = $psk2" "$srv"; then fail "second device preshared key not enrolled"; fi
grep -qx 'ChimeraPQ = true' "$root/etc/chimera/clients/laptop.conf" || fail "second device post-quantum settings"
grep -q "^Address = 10.203.71.3/24, " "$root/etc/chimera/clients/laptop.conf" || fail "second client address"
grep -qx 'AllowedIPs = 0.0.0.0/0, ::/0' "$root/etc/chimera/clients/laptop.conf" || fail "add-client keeps full tunnel"
check_ipv6
[[ $(grep -c '^\[Peer\]' "$root/etc/chimera/server.conf") == 2 ]] || fail "second peer not enrolled"
"$scratch/chimera-server" --config "$root/etc/chimera/server.conf" --check >/dev/null || fail "config check after add-client"
"$scratch/chimera-server" --config "$root/etc/chimera/clients/laptop.conf" --check >/dev/null || fail "second client profile rejected"
check_obfuscation "$root/etc/chimera/server.conf" "$root/etc/chimera/clients/laptop.conf"
setup enable-obfuscation >/dev/null 2>&1 && fail "enable-obfuscation ran on an obfuscated install"
setup add-client laptop >/dev/null 2>&1 && fail "duplicate client accepted"
setup add-client 'bad name' >/dev/null 2>&1 && fail "invalid client name accepted"
grep -q 'Clients:      client1 laptop' <<<"$(setup status)" || fail "status"
grep -q 'Mode:         full tunnel (internet via eth0' <<<"$(setup status)" || fail "status mode"
grep -q 'Autopilot:    on (.*2 device certificate' <<<"$(setup status)" || fail "status Autopilot"
grep -q 'Disguise:     on' <<<"$(setup status)" || fail "status disguise"
grep -q '^AutopilotSite = ' "$root/etc/chimera/clients/laptop.conf" || fail "second client website certificate"
[[ $(grep -c '^AutopilotSiteKey' "$root/etc/chimera/server.conf") == 1 ]] || fail "website lines duplicated"
[[ $(sed -n 's/^AutopilotClientPins = //p' "$root/etc/chimera/server.conf" | tr ',' '\n' | grep -c .) == 2 ]] || fail "add-client pin not added"
grep -qx 'ChimeraAutopilot = on' "$root/etc/chimera/clients/laptop.conf" || fail "second client Autopilot"
[[ $(grep -c '^ChimeraAutopilot' "$root/etc/chimera/server.conf") == 1 ]] || fail "Autopilot block duplicated"
setup --binary "$scratch/chimera-server" >/dev/null 2>&1 && fail "second install accepted"

# A lost device: its key and its certificate go, the other's stay.
[[ "$(setup list-clients)" == $'client1 10.203.71.2\nlaptop 10.203.71.3' ]] || fail "list-clients: $(setup list-clients)"
lost_pin="$(sed -n 's/^AutopilotCert = //p' "$root/etc/chimera/clients/laptop.conf" | base64 -d | sha256sum | cut -c1-64)"
kept_pin="$(sed -n 's/^AutopilotCert = //p' "$c1" | base64 -d | sha256sum | cut -c1-64)"
grep -q "$lost_pin" "$srv" || fail "the certificate of the device was not there to begin with"
cp "$srv" "$scratch/before"
setup remove-client nobody >/dev/null 2>&1 && fail "removed a device that does not exist"
cmp -s "$srv" "$scratch/before" || fail "a refused removal changed the configuration"
setup remove-client laptop > /dev/null || fail "remove-client"
[[ "$(setup list-clients)" == 'client1 10.203.71.2' ]] || fail "the removed device is still listed"
grep -rqF -e "$lost_pin" -e "$psk2" "$root/etc/chimera" && fail "something that lets the removed device in was left"
if ! grep -q "$kept_pin" "$srv" || ! grep -qx "PresharedKey = $psk1" "$srv"; then fail "the other device was removed too"; fi
check_ipv6
"$scratch/chimera-server" --config "$srv" --check >/dev/null || fail "config check after remove-client"
setup remove-client client1 >/dev/null 2>&1 && fail "removed the only device"
setup add-client laptop > /dev/null || fail "add-client after remove-client"
check_ipv6

setup uninstall >/dev/null
[[ ! -e "$root/usr/local/sbin/chimera-server" && ! -e "$root/etc/systemd/system/chimera-server.service" ]] || fail "uninstall left files"
[[ -f "$c1" ]] || fail "uninstall without --purge removed keys"
setup --binary "$scratch/chimera-server" >/dev/null 2>&1 && fail "install over kept keys accepted"
setup uninstall --purge >/dev/null
[[ -z "$(find "$root" -type f)" ]] || fail "purge left files"

# A domain names the certificate and site, and devices send it as the name.
setup --binary "$scratch/chimera-server" --domain www.example.org > /dev/null
grep -qx 'AutopilotServerName = www.example.org' "$c1" || fail "domain server name"
grep -q 'www.example.org' "$root/etc/chimera/site/index.html" || fail "site not named after the domain"
"$scratch/chimera-server" --config "$c1" --check >/dev/null || fail "domain client profile rejected"
"$scratch/chimera-server" --config "$root/etc/chimera/server.conf" --check >/dev/null || fail "domain server config check"
setup uninstall --purge >/dev/null
setup --binary "$scratch/chimera-server" --domain 'bad domain' >/dev/null 2>&1 && fail "invalid domain accepted"

# --no-disguise keeps the client-certificate carriers; enable-disguise turns
# the website disguise on later and updates every saved device profile.
setup --binary "$scratch/chimera-server" --no-disguise > /dev/null
grep -Eq '^AutopilotServerName = chimera-[0-9a-f]{12}$' "$c1" || fail "no-disguise server name"
grep -q '^AutopilotSite' "$c1" "$root/etc/chimera/server.conf" && fail "no-disguise wrote website lines"
"$scratch/chimera-server" --config "$c1" --check >/dev/null || fail "no-disguise client profile rejected"
grep -q 'Disguise:     off' <<<"$(setup status)" || fail "status disguise off"
setup add-client phone > /dev/null
pin_before="$(sed -n 's/^AutopilotCert = //p' "$root/etc/chimera/clients/phone.conf")"
setup enable-disguise > /dev/null || fail "enable-disguise"
for c in "$c1" "$root/etc/chimera/clients/phone.conf"; do
  grep -qx 'AutopilotServerName = 203.0.113.7' "$c" || fail "enable-disguise server name in $c"
  [[ $(grep -c '^AutopilotSite = ' "$c") == 1 ]] || fail "enable-disguise website certificate in $c"
  "$scratch/chimera-server" --config "$c" --check >/dev/null || fail "enable-disguise profile $c rejected"
  [[ $(mode "$c") == 600 ]] || fail "enable-disguise profile $c not private"
done
[[ "$(sed -n 's/^AutopilotCert = //p' "$root/etc/chimera/clients/phone.conf")" == "$pin_before" ]] || fail "enable-disguise changed a device certificate"
grep -q '^AutopilotSiteKey = ' "$root/etc/chimera/server.conf" || fail "enable-disguise server website key"
[[ -s "$root/etc/chimera/site/index.html" ]] || fail "enable-disguise website"
"$scratch/chimera-server" --config "$root/etc/chimera/server.conf" --check >/dev/null || fail "enable-disguise server config"
grep -q 'Disguise:     on' <<<"$(setup status)" || fail "status disguise after enable"
setup enable-disguise >/dev/null 2>&1 && fail "enable-disguise ran twice"
setup add-client tablet > /dev/null
grep -q '^AutopilotSite = ' "$root/etc/chimera/clients/tablet.conf" || fail "add-client after enable-disguise"
setup uninstall --purge >/dev/null

# --no-obfuscation leaves it off; enable-obfuscation turns it on later for
# the server and every saved device profile.
setup --binary "$scratch/chimera-server" --no-obfuscation > /dev/null
[[ -e "$root/etc/chimera/obfuscation.conf" ]] && fail "no-obfuscation saved values"
[[ -z "$(awg_lines "$c1")$(awg_lines "$root/etc/chimera/server.conf")" ]] || fail "no-obfuscation wrote AmneziaWG settings"
if ! grep -qx 'MTU = 1420' "$c1" || ! grep -qx 'MTU = 1420' "$root/etc/chimera/server.conf"; then fail "no-obfuscation changed the MTU"; fi
grep -q "Obfuscation:  off" <(setup status) || fail "status obfuscation off"
setup add-client phone > /dev/null
setup enable-obfuscation > "$scratch/obfs.log" || fail "enable-obfuscation"
grep -q "show-client" "$scratch/obfs.log" || fail "enable-obfuscation does not say to import the profiles"
check_obfuscation "$root/etc/chimera/server.conf" "$c1" "$root/etc/chimera/clients/phone.conf"
for c in "$root/etc/chimera/server.conf" "$c1" "$root/etc/chimera/clients/phone.conf"; do
  "$scratch/chimera-server" --config "$c" --check >/dev/null || fail "enable-obfuscation file $c rejected"
  [[ $(mode "$c") == 600 ]] || fail "enable-obfuscation file $c not private"
done
[[ -z "$(find "$root/etc/chimera" -name '*.next' -o -name '*.obfs')" ]] || fail "enable-obfuscation left temporary files"
grep -q "Obfuscation:  on" <(setup status) || fail "status obfuscation after enable"
setup enable-obfuscation >/dev/null 2>&1 && fail "enable-obfuscation ran twice"
setup add-client tablet > /dev/null
check_obfuscation "$root/etc/chimera/clients/tablet.conf"
setup uninstall --purge >/dev/null

# A DNS-name endpoint gets no spare list (EndpointPool needs a literal IP).
setup --binary "$scratch/chimera-server" --endpoint vpn.example.org > /dev/null
grep -qx 'Endpoint = vpn.example.org:51820' "$c1" || fail "DNS endpoint"
grep -q '^EndpointPool' "$c1" && fail "DNS endpoint must not get a pool"
grep -q '^ChimeraAutopilot' "$c1" && fail "DNS endpoint must not get Autopilot"
"$scratch/chimera-server" --config "$c1" --check >/dev/null || fail "DNS-name client profile rejected"
setup uninstall --purge >/dev/null

# Several server addresses: named at install, or added later.
six=""
pool='EndpointPool = 203.0.113.7:4500,203.0.113.7:3478,203.0.113.7:20001,203.0.113.8:51820,203.0.113.8:4500,203.0.113.8:3478,203.0.113.8:20001'
setup --binary "$scratch/chimera-server" --extra-addresses 203.0.113.8 > /dev/null
grep -qx "$pool" "$c1" || fail "extra address at install"
setup uninstall --purge >/dev/null
setup --binary "$scratch/chimera-server" > /dev/null
setup add-address 203.0.113.8 > /dev/null
grep -qx "$pool" "$c1" || fail "add-address did not update the profile"
[[ $(grep -c '^EndpointPool' "$c1") == 1 && $(mode "$c1") == 600 ]] || fail "profile damaged by add-address"
setup add-address 203.0.113.8 >/dev/null 2>&1 && fail "the same address was added twice"
setup add-address 203.0.113.7 >/dev/null 2>&1 && fail "the main address was added again"
setup add-address 300.1.1.1 >/dev/null 2>&1 && fail "an invalid address was added"
setup add-client phone > /dev/null
grep -qx "$pool" "$root/etc/chimera/clients/phone.conf" || fail "a new device does not get the extra address"
"$scratch/chimera-server" --config "$c1" --check >/dev/null || fail "profile with an extra address rejected"
setup uninstall --purge >/dev/null

# A server without IPv6, and one where it is not wanted.
six=""
setup --binary "$scratch/chimera-server" > /dev/null
grep -qx 'AllowedIPs = 0.0.0.0/0' "$c1" || fail "IPv4 server offers IPv6"
grep -q '::' "$c1" "$root/etc/chimera/server.conf" && fail "IPv4 server mentions IPv6"
grep -qx 'AutopilotTLS = 0.0.0.0:443' "$root/etc/chimera/server.conf" || fail "IPv4 server listens on IPv6"
setup enable-ipv6 >/dev/null 2>&1 && fail "enable-ipv6 without IPv6"
setup add-client phone > /dev/null
old1="$(cat "$c1")"
# The server gets IPv6 later: the devices keep keys and addresses.
six=2001:db8::7
setup enable-ipv6 > "$scratch/six.log" || fail "enable-ipv6"
grep -q "show-client" "$scratch/six.log" || fail "enable-ipv6 does not say to import the profiles"
check_ipv6
[[ "$(grep -E '^(PrivateKey|PresharedKey|PublicKey|S1|AutopilotCert) =' <<<"$old1")" == "$(grep -E '^(PrivateKey|PresharedKey|PublicKey|S1|AutopilotCert) =' "$c1")" ]] || fail "enable-ipv6 changed a key"
for c in "$root/etc/chimera/server.conf" "$root/etc/chimera/clients/"*.conf; do
  "$scratch/chimera-server" --config "$c" --check >/dev/null || fail "enable-ipv6 file $c rejected"
  [[ $(mode "$c") == 600 ]] || fail "enable-ipv6 file $c not private"
done
[[ -z "$(find "$root/etc/chimera" -name '*.next' -o -name '*.v6*' -o -name '*.plain*')" ]] || fail "enable-ipv6 left temporary files"
grep -q 'IPv6:         carried' <<<"$(setup status)" || fail "status IPv6"
setup enable-ipv6 >/dev/null 2>&1 && fail "enable-ipv6 ran twice"
setup add-client tablet > /dev/null
check_ipv6
grep -q '^TUNNEL_V6=fd' "$root/etc/chimera/firewall.sh" || fail "firewall exceptions without IPv6"
setup uninstall --purge >/dev/null
setup --binary "$scratch/chimera-server" --no-ipv6 > /dev/null
grep -qx 'AllowedIPs = 0.0.0.0/0' "$c1" || fail "--no-ipv6"
setup update --binary "$scratch/chimera-server" > /dev/null || fail "update after --no-ipv6"
grep -qx 'AllowedIPs = 0.0.0.0/0' "$c1" || fail "update turned IPv6 on against --no-ipv6"
setup uninstall --purge >/dev/null
# An update turns it on by itself.
six=""
setup --binary "$scratch/chimera-server" > /dev/null
sed -i -E '/^(IPV6|TUNNEL_V6)/d' "$root/etc/chimera/setup.env"
six=2001:db8::7
setup update --binary "$scratch/chimera-server" > /dev/null || fail "update to IPv6"
check_ipv6
setup uninstall --purge >/dev/null

# Updating keeps every key and profile, and brings what an install from
# before 1.0.6 does not have yet.
setup --binary "$scratch/chimera-server" > /dev/null
conf="$root/etc/chimera"
keys="$(cat "$conf/server.conf" "$c1" "$conf/autopilot/ca.key" "$conf/obfuscation.conf" | sha256sum)"
sed -i -E '/^(AP_|UFW_|FIREWALL)/d' "$conf/setup.env"; echo 'FIREWALL=1' >> "$conf/setup.env"
rm "$conf/firewall.sh"
sed -i '/firewall.sh/d' "$dropin"
setup update --binary "$scratch/chimera-server" > "$scratch/update.log" || fail "update"
grep -q 'Devices keep their profiles' "$scratch/update.log" || fail "update does not say that profiles stay"
[[ "$(cat "$conf/server.conf" "$c1" "$conf/autopilot/ca.key" "$conf/obfuscation.conf" | sha256sum)" == "$keys" ]] || fail "update changed a key or profile"
grep -q 'firewall.sh up' "$dropin" || fail "update did not renew the service settings"
bash -n "$conf/firewall.sh" || fail "firewall exceptions are not a valid script"
grep -qx 'PORTS=(udp 51820 udp 8443 udp 443 tcp 443)' "$conf/firewall.sh" || fail "ports of the firewall exceptions"
grep -qx 'AP_TLS_PORT=443' "$conf/setup.env" || fail "update did not record the ports"
[[ $(mode "$conf/setup.env") == 600 ]] || fail "setup.env not private"
printf '#!/bin/sh\nexit 1\n' > "$scratch/broken"; chmod +x "$scratch/broken"
setup update --binary "$scratch/broken" >/dev/null 2>&1 && fail "update to a broken version accepted"
grep -q Chimera <<<"$("$root/usr/local/sbin/chimera-server" version)" || fail "a refused update replaced the server"
setup check bogus >/dev/null 2>&1 && fail "unknown check option accepted"
setup uninstall --purge >/dev/null
[[ -z "$(find "$root" -type f)" ]] || fail "purge left files after an update"
setup update >/dev/null 2>&1 && fail "update without an install accepted"
setup check --fix >/dev/null 2>&1 && fail "check --fix without an install accepted"

# A temporary IPv6 address changes every day, so profiles get the lasting one.
cat > "$scratch/ip" <<'IP'
#!/bin/sh
case "$*" in
  *"route get"*) echo "2606:4700:4700::1111 from :: via fe80::1 dev eth0 src $SRC metric 100 pref medium";;
  *"addr show"*) printf '%s\n' '2: eth0    inet6 2001:db8:1::beef/64 scope global temporary dynamic \       valid_lft 600sec' \
    '2: eth0    inet6 2001:db8:1::dead/64 scope global deprecated dynamic mngtmpaddr \       valid_lft 600sec' \
    '2: eth0    inet6 2001:db8:1::a/64 scope global dynamic mngtmpaddr \       valid_lft 600sec' '3: wg0    inet6 fd00::1/64 scope global \       valid_lft forever';;
esac
IP
chmod +x "$scratch/ip"
found() { SRC="$1" PATH="$scratch:$PATH" bash -c 'set -euo pipefail; eval "$(sed -n "/^find_public_v6()/,/^}/p" deploy/linux/chimera-setup.sh)"; find_public_v6; echo "$PUBLIC_V6"'; }
[[ "$(found 2001:db8:1::beef)" == 2001:db8:1::a ]] || fail "a temporary IPv6 address was chosen"
[[ "$(found 2001:db8:1::a)" == 2001:db8:1::a && "$(found 2001:db8:1::c)" == 2001:db8:1::c ]] || fail "a lasting IPv6 address was changed"
[[ -z "$(found fd00::1)" ]] || fail "a private address was taken for a public one"
echo "server setup script: all checks passed"
