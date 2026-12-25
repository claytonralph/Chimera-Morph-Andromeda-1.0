// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"testing"
)

func TestDeviceRuntimeZeroValueAndAtomicConfig(t *testing.T) {
	var runtime DeviceRuntime
	if runtime.Config.Enabled.Load() || runtime.Config.Genome.Load() ||
		runtime.Config.Adaptive.Load() || runtime.Config.TimingEnabled.Load() ||
		runtime.Config.V6SafetyGuard.Load() || runtime.Config.V93LiveObserver.Load() ||
		runtime.Config.ProbeGovernorEnabled.Load() {
		t.Fatal("device Morph/Genome options must remain disabled by default")
	}
	if got := runtime.Config.MaxPadding.Load(); got != 0 {
		t.Fatalf("default maximum padding = %d, want 0", got)
	}
	runtime.Config.Enabled.Store(true)
	runtime.Config.MaxPadding.Store(128)
	if !runtime.Config.Enabled.Load() || runtime.Config.MaxPadding.Load() != 128 {
		t.Fatal("Core-owned device config atomic readback failed")
	}
}
