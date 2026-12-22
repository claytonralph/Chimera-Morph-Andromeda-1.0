// SPDX-License-Identifier: Apache-2.0

package awgadapter

func (w *coreTun) testMorphPaddingDecisions() uint64 {
	d, _, _ := w.packetRuntime.PaddingCounters()
	return d
}
func (w *coreTun) testMorphPaddedPackets() uint64 {
	_, p, _ := w.packetRuntime.PaddingCounters()
	return p
}
func (w *coreTun) testMorphPaddingBytes() uint64 {
	_, _, b := w.packetRuntime.PaddingCounters()
	return b
}
func (w *coreTun) testGenomeDecisions() uint64 { return w.runtimeEvidence().GenomeDecisions }
