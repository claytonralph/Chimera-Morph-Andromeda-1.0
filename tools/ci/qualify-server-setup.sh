#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# "Set up a new server" against a real SSH server and systemd, on a disposable
# machine: a user with a password and sudo, an unconfirmed server key, a new
# installation, a second device, and an update of an older server.
#   sudo bash tools/ci/qualify-server-setup.sh APP_PACKAGE_DIR SERVER_PACKAGE.tar.gz [OLDER_SERVER_PACKAGE_DIR]
set -euo pipefail
[[ $EUID -eq 0 && $# -ge 2 ]] || { echo "usage: sudo bash qualify-server-setup.sh APP_DIR SERVER.tar.gz [OLDER_DIR]" >&2; exit 1; }
app="$(cd "$1" && pwd)" package="$(realpath "$2")" old="${3:+$(cd "$3" && pwd)}"
fail() { echo "FAIL: $*" >&2; exit 1; }
work="$(mktemp -d)"
cp "$package" "$app/"
# A documentation address: nothing connects to this server.
export CHIMERA_PUBLIC_IPV4=203.0.113.7 CHIMERA_PUBLIC_IPV6=
printf 'CHIMERA_PUBLIC_IPV4=203.0.113.7\nCHIMERA_PUBLIC_IPV6=\n' >> /etc/environment
mkdir -p /run/sshd /etc/ssh/sshd_config.d
printf 'PasswordAuthentication yes\nPermitRootLogin prohibit-password\n' > /etc/ssh/sshd_config.d/00-chimera-test.conf
systemctl restart ssh
user=setuptest password="p'a ss\"\$x$RANDOM"
useradd -m -s /bin/bash "$user"
printf '%s:%s\n' "$user" "$password" | chpasswd
usermod -aG sudo "$user"
export CHIMERA_SSH_PASSWORD="$password"
setup() { "$app/chimera" setup-server --host 127.0.0.1 "$@" 2>&1; }

out="$(setup --user "$user" --device laptop --output "$work/one.conf" || true)"
fingerprint="$(grep -o 'SHA256:[A-Za-z0-9+/]*' <<<"$out" | tail -n 1)"
[[ -n "$fingerprint" && ! -e /etc/chimera ]] || fail "the server's key was not shown first: $out"
echo "PASS: shows the server's key before anything is sent"
out="$(CHIMERA_SSH_PASSWORD=wrong setup --user "$user" --device laptop --output "$work/no.conf" --fingerprint "$fingerprint" || true)"
grep -q 'refused the user name, password or key' <<<"$out" || fail "wrong password: $out"
echo "PASS: says that a password is wrong"

out="$(setup --user "$user" --device laptop --output "$work/one.conf" --fingerprint "$fingerprint")" || fail "$out"
echo "$out"
grep -qF "$password" <<<"$out" && fail "the password was printed"
systemctl is-active --quiet chimera-server || fail "service is not running"
[[ "$(stat -c %a "$work/one.conf")" == 600 ]] || fail "the profile is readable by others"
cmp <(tr -d '[:space:]' < "$work/one.conf") <(tr -d '[:space:]' < /etc/chimera/clients/laptop.conf) || fail "the profile differs from the server's"
echo "PASS: installs a server with a password and sudo"

ssh-keygen -q -t ed25519 -N 'word of its own' -f "$work/key"
install -d -m 700 /root/.ssh
cat "$work/key.pub" >> /root/.ssh/authorized_keys
CHIMERA_SSH_PASSWORD='word of its own' setup --key "$work/key" --device phone --output "$work/two.conf" --fingerprint "$fingerprint" || fail "second device"
grep -q '^Endpoint = 203.0.113.7:' "$work/two.conf" || fail "second profile"
cmp -s "$work/one.conf" "$work/two.conf" && fail "both devices got the same profile"
systemctl is-active --quiet chimera-server || fail "service after the second device"
echo "PASS: adds a second device as root with a protected key"
export CHIMERA_SSH_PASSWORD='word of its own'
out="$(setup --key "$work/key" --devices --fingerprint "$fingerprint")" || fail "devices: $out"
[[ "$(cut -f 1 <<<"$out" | grep -cx 'laptop\|phone')" == 2 ]] || fail "devices: $out"
echo "PASS: shows the devices"
out="$(setup --key "$work/key" --remove laptop --fingerprint "$fingerprint")" || fail "remove: $out"
grep -q $'^laptop\t' <<<"$out" && fail "still there: $out"
[[ "$(grep -c '^\[Peer\]' /etc/chimera/server.conf)" == 1 && ! -e /etc/chimera/clients/laptop.conf ]] || fail "the removed device is still let in"
systemctl is-active --quiet chimera-server || fail "service after removing a device"
echo "PASS: removes one"
export CHIMERA_SSH_PASSWORD="$password"
compgen -G '/root/.chimera-setup-*' > /dev/null && fail "temporary files left on the server"
echo "PASS: leaves no temporary files"
tar -xzf "$package" -C "$work"
new="$(echo "$work"/chimera-server-*)"
bash "$new/chimera-setup.sh" uninstall --purge > /dev/null || fail "uninstall"

if [[ -n "$old" ]]; then
  bash "$old/chimera-setup.sh" > /dev/null || fail "install of the older version"
  before="$(/usr/local/sbin/chimera-server version)" key="$(grep '^PrivateKey' /etc/chimera/server.conf)"
  setup --key "$work/key" --user root --device tablet --output "$work/three.conf" --fingerprint "$fingerprint" && fail "used the wrong passphrase"
  CHIMERA_SSH_PASSWORD='word of its own' setup --key "$work/key" --device tablet --output "$work/three.conf" --fingerprint "$fingerprint" || fail "update"
  [[ "$(/usr/local/sbin/chimera-server version)" != "$before" ]] || fail "still $before"
  [[ "$(grep '^PrivateKey' /etc/chimera/server.conf)" == "$key" ]] || fail "the server's key changed"
  systemctl is-active --quiet chimera-server || fail "service after the update"
  echo "PASS: updates $before and adds a device to it"
  bash "$new/chimera-setup.sh" uninstall --purge > /dev/null || fail "uninstall"
fi
