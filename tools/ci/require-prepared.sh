# shellcheck shell=bash
# SPDX-License-Identifier: Apache-2.0
#
# Sourced by the gate and the packaging scripts. Chimera builds against two
# upstream modules with build-time hooks: AmneziaWG (tools/prepare_awg.py)
# and quic-go (tools/prepare_quic.py). Each script verifies the pinned module,
# adds the hooks to a copy and points the local go.work at it. Stop early,
# with the fix, if either has not been run. (go doc resolves through go.work,
# so this needs no paths and works the same on Windows.)
require_prepared() {
  if ! go doc github.com/amnezia-vpn/amneziawg-go/v3/device Device.SetChimeraPaddingSelector >/dev/null 2>&1; then
    echo "AmneziaWG is not prepared: run python3 -B tools/prepare_awg.py first (a local go.work edit; do not commit it)" >&2
    return 1
  fi
  if ! go doc github.com/quic-go/quic-go SetClientTLS >/dev/null 2>&1; then
    echo "quic-go is not prepared: run python3 -B tools/prepare_quic.py first (a local go.work edit; do not commit it)" >&2
    return 1
  fi
}
