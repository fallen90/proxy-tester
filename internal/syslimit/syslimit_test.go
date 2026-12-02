package syslimit

import (
	"context"
	"testing"
	"time"
)

func TestDetectAndTune(t *testing.T) {
	prof := DetectAndTune(0, 4)
	if prof.NumCPU < 1 {
		t.Fatalf("expected NumCPU >= 1, got %d", prof.NumCPU)
	}
	if prof.RaisedNoFile == 0 {
		t.Fatalf("expected RaisedNoFile > 0")
	}
	if prof.EphemeralPortsAvail <= 0 {
		t.Fatalf("expected EphemeralPortsAvail > 0, got %d", prof.EphemeralPortsAvail)
	}
	if !prof.AutoScaled || prof.EffectiveConcurrency < 64 {
		t.Fatalf("expected auto-scaled concurrency >= 64, got %+v", prof)
	}
	if prof.RecommendedMax < prof.RecommendedInitial {
		t.Fatalf("RecommendedMax (%d) < RecommendedInitial (%d)", prof.RecommendedMax, prof.RecommendedInitial)
	}
	t.Logf("System profile: %+v", prof)
}

func TestAdaptiveControllerAIMD(t *testing.T) {
	ac := NewAdaptiveController(100, 32, 400, true)
	ctx := context.Background()

	// Saturate >= 75% to trigger additive increase
	for i := 0; i < 80; i++ {
		if !ac.Acquire(ctx) {
			t.Fatal("failed to acquire")
		}
	}
	ac.RecordCompletion(false)
	lim, active := ac.Step()
	if active != 80 {
		t.Fatalf("active = %d, want 80", active)
	}
	if lim <= 100 {
		t.Fatalf("expected limit to scale up from 100, got %d", lim)
	}

	// Simulate local socket pressure -> multiplicative decrease
	ac.RecordCompletion(true)
	lim2, _ := ac.Step()
	if lim2 >= lim {
		t.Fatalf("expected limit to back off below %d, got %d", lim, lim2)
	}

	for i := 0; i < 80; i++ {
		ac.Release()
	}
}

func TestAdaptiveControllerCancel(t *testing.T) {
	ac := NewAdaptiveController(1, 1, 1, false)
	if !ac.Acquire(context.Background()) {
		t.Fatal("first acquire failed")
	}
	defer ac.Release()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if ac.Acquire(ctx) {
		t.Fatal("expected canceled acquire to return false")
	}
}
