#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Execute the opt-in platform tests only in a disposable network namespace.
set -euo pipefail
cd "$(dirname "$0")/../.."
work="$(mktemp -d)"
ns="chimera-ci-$$"
cleanup() {
  local status=$?
  sudo ip netns del "$ns" || status=1
  rm -rf "$work"
  exit "$status"
}
command -v ip
command -v nft
sudo modprobe tun || test -c /dev/net/tun
test -c /dev/net/tun
go test -c -tags chimera_native_acceptance -o "$work/platform.test" ./transport/platform
sudo ip netns add "$ns"
trap cleanup EXIT
sudo ip netns exec "$ns" ip link set lo up
sudo ip netns exec "$ns" ip tuntap add dev chci0 mode tun
sudo ip netns exec "$ns" ip link add chpv0 type dummy
sudo ip netns exec "$ns" env CHIMERA_NATIVE_PLATFORM_ACCEPTANCE=1 CHIMERA_NATIVE_TUN=chci0 "$work/platform.test" -test.v -test.count=1 -test.run '^TestNativeLinux(NetworkPlanOwnership|GatewayPolicyKernelReadback)$' | tee "$work/native.log"
for name in TestNativeLinuxNetworkPlanOwnership TestNativeLinuxGatewayPolicyKernelReadback; do
  grep -F -- "--- PASS: $name" "$work/native.log"
done
