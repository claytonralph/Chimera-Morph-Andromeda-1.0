// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package platform

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestNativeAddressReadinessLifecycle(t *testing.T) {
	for _, mode := range []string{"ready", "pending then ready", "terminal", "deadline", "late success", "cancelled"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			if mode == "cancelled" {
				cancel()
			}
			calls := 0
			fault := errors.New("fixture terminal")
			err := waitAddressReadiness(ctx, time.Millisecond, func() (bool, error) {
				calls++
				switch mode {
				case "pending then ready":
					return calls == 2, nil
				case "terminal":
					return false, fault
				case "deadline":
					return false, nil
				case "late success":
					cancel()
					return true, nil
				default:
					return true, nil
				}
			})
			switch mode {
			case "ready":
				if err != nil || calls != 1 {
					t.Fatal(err, calls)
				}
			case "pending then ready":
				if err != nil || calls != 2 {
					t.Fatal(err, calls)
				}
			case "terminal":
				if !errors.Is(err, fault) || calls != 1 {
					t.Fatal(err, calls)
				}
			case "deadline":
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatal(err, calls)
				}
			case "late success":
				if !errors.Is(err, context.Canceled) || calls != 1 {
					t.Fatal(err, calls)
				}
			case "cancelled":
				if !errors.Is(err, context.Canceled) || calls != 0 {
					t.Fatal(err, calls)
				}
			}
		})
	}
}

func TestWindowsAddressReadinessTransaction(t *testing.T) {
	for _, mode := range []string{"ready", "pending then ready", "duplicate", "unknown", "cancelled"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			calls, undos := 0, 0
			plan := winPlan()
			cleanup, err := confirmAppliedNetworkPlan(onceCleanup(func() error { undos++; return nil }), nil, func() error {
				return confirmWindowsNetworkPlanContext(ctx, plan, 42, func(script string) (string, error) {
					calls++
					for _, check := range []string{"AddressState -eq 'Tentative'", "AddressState -ne 'Preferred'", "PLAN-PENDING"} {
						if !strings.Contains(script, check) {
							t.Fatal("missing readiness check", check)
						}
					}
					if strings.Contains(script, "Set-Net") || strings.Contains(script, "New-Net") {
						t.Fatal("readiness must be read only")
					}
					switch mode {
					case "pending then ready":
						if calls == 1 {
							return "PLAN-PENDING", nil
						}
					case "duplicate":
						return "", errors.New("duplicate address")
					case "unknown":
						return "UNKNOWN", nil
					case "cancelled":
						cancel()
						return "PLAN-CONFIRMED", nil
					}
					return "PLAN-CONFIRMED", nil
				})
			})
			if mode == "ready" || mode == "pending then ready" {
				if err != nil || cleanup == nil || undos != 0 {
					t.Fatal(err, undos)
				}
				if mode == "pending then ready" && calls != 2 {
					t.Fatal(calls)
				}
				if err := cleanup(); err != nil || undos != 1 {
					t.Fatal(err, undos)
				}
			} else if cleanup != nil || !errors.Is(err, errNetworkPlanReadback) || undos != 1 || calls != 1 {
				t.Fatal(err, undos, calls)
			}
		})
	}
}
