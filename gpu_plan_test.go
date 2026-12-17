//go:build amd64

package main

import "testing"

func TestGPUBatchPlan(t *testing.T) {
	bytes, strs, slots := gpuBatchPlan(true, 16<<30, 4<<30)
	if slots != 2 || bytes != 32<<20 || strs != 65536 {
		t.Fatalf("apu plan bytes=%d strs=%d slots=%d", bytes, strs, slots)
	}
	bytes, strs, slots = gpuBatchPlan(false, 48<<30, 12<<30)
	if slots != 2 || bytes != 512<<20 {
		t.Fatalf("discrete plan bytes=%d strs=%d slots=%d", bytes, strs, slots)
	}
	if strs < 65536 {
		t.Fatalf("discrete strs %d", strs)
	}
}

func TestPreferDiscrete(t *testing.T) {
	apu := clDeviceInfo{name: "vega", unified: true, computeUnits: 8, globalMem: 16 << 30}
	rtx := clDeviceInfo{name: "rtx", unified: false, computeUnits: 142, globalMem: 48 << 30}
	if !preferDevice(rtx, apu) {
		t.Fatal("expected discrete GPU to win")
	}
	if preferDevice(apu, rtx) {
		t.Fatal("unified GPU should not outrank discrete")
	}
}

func TestNVIDIAIsDiscrete(t *testing.T) {
	if !nvidiaDiscrete("NVIDIA Corporation", "NVIDIA RTX 6000 Ada Generation") {
		t.Fatal("expected NVIDIA GPU to be treated as discrete")
	}
	if nvidiaDiscrete("Advanced Micro Devices, Inc.", "gfx90c") {
		t.Fatal("APU vendor should not match NVIDIA")
	}
}

func TestPickLocalDiscrete(t *testing.T) {
	if got := pickLocalSize(1024, 32, true); got != 256 {
		t.Fatalf("discrete local %d", got)
	}
	if got := pickLocalSize(256, 64, false); got != 64 {
		t.Fatalf("apu local %d", got)
	}
}
