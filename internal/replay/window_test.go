package replay

import "testing"

func TestWindowFirstPacketZero(t *testing.T) {
	var w Window
	if !w.Allow(0) {
		t.Fatalf("expected counter 0 to be accepted as first packet")
	}
	if w.Allow(0) {
		t.Fatalf("expected duplicate counter 0 to be rejected")
	}
}

func TestWindowSequentialAndDuplicate(t *testing.T) {
	var w Window
	for i := uint64(1); i <= 10; i++ {
		if !w.Allow(i) {
			t.Fatalf("expected counter %d to be accepted", i)
		}
	}
	for i := uint64(1); i <= 10; i++ {
		if w.Allow(i) {
			t.Fatalf("expected duplicate counter %d to be rejected", i)
		}
	}
}

func TestWindowOutOfOrder(t *testing.T) {
	var w Window

	if !w.Allow(10) {
		t.Fatalf("expected counter 10 to be accepted")
	}
	for _, c := range []uint64{7, 9, 8, 1} {
		if !w.Allow(c) {
			t.Fatalf("expected out-of-order counter %d to be accepted", c)
		}
	}
	for _, c := range []uint64{7, 8, 9, 10, 1} {
		if w.Allow(c) {
			t.Fatalf("expected replayed counter %d to be rejected", c)
		}
	}
}

func TestWindowBoundaryAndExpiry(t *testing.T) {
	var w Window

	if !w.Allow(100) {
		t.Fatalf("expected counter 100 to be accepted")
	}
	// Exact lower boundary of the 64-bit window: 100 - 63 = 37 (accepted).
	if !w.Allow(100 - (WindowSize - 1)) {
		t.Fatalf("expected boundary counter %d to be accepted", 100-(WindowSize-1))
	}
	// One step past the boundary: 100 - 64 = 36 (expired).
	if w.Allow(100 - WindowSize) {
		t.Fatalf("expected expired counter %d to be rejected", 100-WindowSize)
	}
}

func TestWindowLargeJump(t *testing.T) {
	var w Window

	if !w.Allow(5) {
		t.Fatalf("expected counter 5 to be accepted")
	}
	if !w.Allow(200) {
		t.Fatalf("expected counter 200 to be accepted")
	}
	// Old counter is outside the new window.
	if w.Allow(5) {
		t.Fatalf("expected old counter 5 to be rejected after jump")
	}
	// Counter within the new window (not seen before) is accepted.
	if !w.Allow(199) {
		t.Fatalf("expected counter 199 to be accepted")
	}
	if w.Allow(200) {
		t.Fatalf("expected duplicate counter 200 to be rejected")
	}
}
