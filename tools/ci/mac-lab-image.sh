#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Builds the small Linux machine that is the internet in the Mac test: a kernel
# and a first file system with the server package in it. Needs Docker.
#
#   tools/ci/mac-lab-image.sh SERVER_PACKAGE_DIR(linux-amd64) OUTPUT_DIR
set -euo pipefail
cd "$(dirname "$0")/../.."
package="$(realpath "${1:?server package}")"
out="$(mkdir -p "${2:?output}" && realpath "$2")"
work="$(mktemp -d)"
mkdir -p "$work/ci"
cp tools/ci/e2e_linux.py tools/ci/e2e_ipv6_linux.py tools/ci/e2e_backup_linux.py tools/ci/mac_lab_server.py "$work/ci/"
cp -R "$package" "$work/server"
cat > "$work/init" <<'EOF'
#!/bin/bash
export PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev 2>/dev/null
ln -s /proc/self/fd /dev/fd; ln -s /proc/self/fd/0 /dev/stdin; mkdir -p /dev/net /run /tmp; mount -t tmpfs tmpfs /run; mount -t tmpfs tmpfs /tmp
for m in virtio_pci virtio_net tun veth nf_tables nft_ct nft_nat nft_masq nft_chain_nat nft_limit nft_log nft_reject_inet nft_fib_inet; do modprobe -q $m; done
[ -e /dev/net/tun ] || mknod /dev/net/tun c 10 200
python3 -B /ci/mac_lab_server.py /server /dev/ttyS1
echo "the lab ended: $?"; sleep 2; echo o > /proc/sysrq-trigger; sleep 60
EOF
chmod +x "$work/init"
cat > "$work/Dockerfile" <<'EOF'
FROM ubuntu:24.04
RUN apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -qy --no-install-recommends linux-image-virtual iproute2 nftables python3-minimal libpython3-stdlib iputils-ping kmod procps ca-certificates > /dev/null
RUN cp /boot/vmlinuz-* /vmlinuz && rm -rf /boot/* /var/lib/apt /var/cache/apt /usr/share/doc /usr/share/man /usr/share/locale /lib/firmware \
 && cd /lib/modules/*/kernel && find . -name '*.ko*' ! -path './net/*' ! -path './drivers/net/tun*' ! -path './drivers/net/veth*' ! -path './drivers/net/virtio*' ! -path './drivers/net/net_failover*' ! -path './drivers/virtio/*' ! -path './lib/*' ! -path './crypto/*' -delete && depmod "$(basename /lib/modules/*)"
COPY ci /ci
COPY server /server
COPY init /init
EOF
docker build -q -t chimera-mac-lab "$work"
id="$(docker create chimera-mac-lab)"
mkdir "$work/root"
docker export "$id" | sudo tar -x -C "$work/root" --exclude='dev/*'
docker rm "$id" > /dev/null
sudo install -m 0644 "$work/root/vmlinuz" "$out/vmlinuz"
sudo rm "$work/root/vmlinuz"
# The server runs only programs that nobody but root could have changed.
sudo chown 0:0 "$work/root"; sudo chmod 755 "$work/root"
(cd "$work/root" && sudo find . -print0 | sudo cpio --null -o -H newc --quiet) | gzip -1 > "$out/initrd.gz"
sudo rm -rf "$work"
ls -l "$out"
