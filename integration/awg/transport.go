// SPDX-License-Identifier: Apache-2.0

package awgadapter

import awgdevice "github.com/amnezia-vpn/amneziawg-go/v3/device"

func (t *coreTun) decideTransportRetry(peer *awgdevice.Peer, attempts, maximum uint32) bool {
	return t.packetRuntime.DecideTransportRetry(peer, attempts, maximum)
}
func (t *coreTun) observeTransportHandshake(peer *awgdevice.Peer) {
	t.packetRuntime.ObserveTransportHandshake(peer)
}
