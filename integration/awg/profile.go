// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
)

// GenerateProfile emits one matched pair configuration block. Apply the same
// block to both endpoints; do not generate independently on each side.
// This changes the protocol appearance, not the underlying confidentiality.
func GenerateProfile() (string, error) {
	var h [4]uint32
	for i := range h {
		for {
			var b [4]byte
			if _, err := rand.Read(b[:]); err != nil {
				return "", err
			}
			v := binary.LittleEndian.Uint32(b[:]) | 0x80000000
			duplicate := false
			for j := 0; j < i; j++ {
				if h[j] == v {
					duplicate = true
				}
			}
			if !duplicate {
				h[i] = v
				break
			}
		}
	}
	return fmt.Sprintf("Jc = 2\nJmin = 32\nJmax = 64\nS1 = 8\nS2 = 12\nS3 = 4\nS4 = 8\nH1 = %d\nH2 = %d\nH3 = %d\nH4 = %d\nChimeraMorph = true\nChimeraMaxPadding = 64\nChimeraGenome = true\nChimeraEvolution = true\nChimeraHourlyBudget = 67108864\nChimeraObserver = true\nChimeraSurvival = true\nChimeraMemory = true\nChimeraMobility = true\nChimeraTransportControl = true\nChimeraSafety = true\nChimeraTiming = true\nChimeraTimingJitterUS = 100\nChimeraTimingGapUS = 250\nChimeraPathIntelligence = true\nChimeraLivingPolicy = true\nChimeraShapingProfile = balanced\n", h[0], h[1], h[2], h[3]), nil
}
