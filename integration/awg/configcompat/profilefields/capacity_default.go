// SPDX-License-Identifier: Apache-2.0

//go:build !windows && !ios

// Pinned compatibility metadata; the runtime adapter checks this at compilation.
package profilefields

const PacketCapacity = 65535
