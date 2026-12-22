// SPDX-License-Identifier: Apache-2.0

package awgadapter

// enduranceDirectClient limits the diagnostic socket choice to the dedicated
// split-tunnel client. Other profiles and managed carriers retain their bind.
func enduranceDirectClient(c Config) bool {
	return c.Interface.AutoRoutes && (c.Interface.Carrier.Mode == "" || c.Interface.Carrier.Mode == "direct") && len(c.Interface.Addresses) == 1 && c.Interface.Addresses[0].String() == "10.203.71.2/24" && len(c.Peers) == 1 && c.Peers[0].Endpoint != "" && len(c.Peers[0].AllowedIPs) == 1 && c.Peers[0].AllowedIPs[0].String() == "10.203.71.1/32"
}
