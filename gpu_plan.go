//go:build amd64

package main

// gpuBatchPlan sizes a batch for the device. Discrete cards get a large
// transfer so PCIe latency is hidden. Unified-memory APUs stay small so a
// laptop does not allocate hundreds of megabytes it cannot usefully overlap.
// slots is 2 so the next upload can run while the current kernel does.
func gpuBatchPlan(unified bool, globalMem, maxAlloc uint64) (maxBytes, maxStrs, slots int) {
	const (
		apuBytes    = 32 << 20
		apuStrs     = 65536
		discreteCap = 512 << 20
		minBatch    = 1 << 20
	)
	slots = 2
	if unified || globalMem < 2<<30 {
		maxBytes = apuBytes
		if maxAlloc > 0 && maxAlloc/4 < uint64(maxBytes) {
			maxBytes = int(maxAlloc / 4)
		}
		if maxBytes < minBatch {
			maxBytes = minBatch
		}
		maxStrs = apuStrs
		if maxStrs*64 > maxBytes {
			maxStrs = maxBytes / 64
		}
		if maxStrs < 1024 {
			maxStrs = 1024
		}
		return maxBytes, maxStrs, slots
	}
	maxBytes = discreteCap
	if maxAlloc/2 > 0 && maxAlloc/2 < uint64(maxBytes) {
		maxBytes = int(maxAlloc / 2)
	}
	// Two text buffers plus offset/length/flag overhead should stay
	// under a quarter of VRAM. A 48 GB card still lands on the 512 MiB cap.
	for maxBytes > apuBytes && uint64(maxBytes)*3 > globalMem/4 {
		maxBytes /= 2
	}
	if maxBytes < apuBytes {
		maxBytes = apuBytes
	}
	maxStrs = maxBytes / 64
	if maxStrs < apuStrs {
		maxStrs = apuStrs
	}
	return maxBytes, maxStrs, slots
}

func preferDevice(a, b clDeviceInfo) bool {
	if a.unified != b.unified {
		return !a.unified
	}
	if a.computeUnits != b.computeUnits {
		return a.computeUnits > b.computeUnits
	}
	return a.globalMem > b.globalMem
}

func pickLocalSize(maxWG, mult uint64, discrete bool) uint64 {
	if maxWG == 0 {
		maxWG = 1
	}
	if mult == 0 {
		mult = 1
	}
	target := uint64(64)
	if discrete && maxWG >= 128 {
		target = 128
		if maxWG >= 256 {
			target = 256
		}
	}
	if target > maxWG {
		target = maxWG
	}
	local := target / mult * mult
	if local == 0 {
		if mult <= maxWG {
			local = mult
		} else {
			local = maxWG
		}
	}
	if local == 0 {
		return 1
	}
	return local
}
