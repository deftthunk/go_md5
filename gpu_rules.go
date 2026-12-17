//go:build amd64

package main

import (
	"encoding/binary"
	"fmt"
	"runtime"
	"unsafe"
)

const ruleBestNone int32 = 0x7fffffff

// rulesBatchStrs caps a word batch so one launch stays inside a signed
// pair index and returns often enough to stop at the first hit.
func rulesBatchStrs(nrules, deviceMax int, discrete bool) int {
	pairs := 1 << 20
	if discrete {
		pairs = 8 << 20
	}
	if nrules < 1 {
		nrules = 1
	}
	n := pairs / nrules
	if n < 1 {
		n = 1
	}
	if deviceMax > 0 && n > deviceMax {
		n = deviceMax
	}
	maxN := (1 << 30) / nrules
	if maxN < 1 {
		maxN = 1
	}
	if n > maxN {
		n = maxN
	}
	return n
}

func (g *gpuDevice) searchRules(next func() (batch, error), rules []rule, ref [16]byte, prog *progress) (string, bool, error) {
	if len(rules) == 0 {
		return "", false, fmt.Errorf("no rules")
	}
	kernel, err := g.makeRulesKernel()
	if err != nil {
		return "", false, err
	}
	defer g.api.releaseKernel(kernel)
	packed := packRules(rules)
	rulesMem, err := g.buffer(clMemReadOnly, uintptr(len(packed)))
	if err != nil {
		return "", false, err
	}
	defer g.api.releaseMem(rulesMem)
	if err := g.writeBlocking(g.queue, rulesMem, packed); err != nil {
		return "", false, err
	}
	bestMem, err := g.buffer(clMemReadWrite, 4)
	if err != nil {
		return "", false, err
	}
	defer g.api.releaseMem(bestMem)
	local, err := g.kernelWorkGroup(kernel)
	if err != nil || local == 0 {
		local = g.local
		if local == 0 {
			local = 64
		}
	}
	t0 := binaryLE(ref[0:4])
	t1 := binaryLE(ref[4:8])
	t2 := binaryLE(ref[8:12])
	t3 := binaryLE(ref[12:16])
	nrules := len(rules)
	for {
		b, err := next()
		if err != nil {
			return "", false, err
		}
		n := len(b.lengths)
		if n == 0 {
			return "", false, nil
		}
		if n > len(g.slots[0].offU32) || len(b.text) > g.maxBytes {
			return "", false, fmt.Errorf("batch exceeds GPU slot capacity")
		}
		best, err := g.runRulesBatch(kernel, rulesMem, bestMem, local, 0, b, nrules, t0, t1, t2, t3)
		if err != nil {
			return "", false, err
		}
		if prog != nil {
			prog.add(uint64(n) * uint64(nrules))
		}
		if best == ruleBestNone {
			continue
		}
		if best < 0 {
			return "", false, fmt.Errorf("GPU rule hit %d is out of range", best)
		}
		word := int(best) / nrules
		ri := int(best) % nrules
		if word < 0 || word >= n || ri < 0 || ri >= nrules {
			return "", false, fmt.Errorf("GPU rule hit %d is out of range", best)
		}
		cand, ok := applyRule(b.line(word), rules[ri])
		if !ok || !confirmBytes(cand, ref) {
			return "", false, fmt.Errorf("GPU rule hit did not confirm")
		}
		return string(cand), true, nil
	}
}

func (g *gpuDevice) makeRulesKernel() (uintptr, error) {
	var kcode int32
	kernel := g.api.createKernel(g.program, "md5_rules", &kcode)
	if kernel == 0 || kcode != clSuccess {
		if kcode == clSuccess {
			kcode = -1
		}
		return 0, clStatus("clCreateKernel md5_rules", kcode)
	}
	return kernel, nil
}

func (g *gpuDevice) runRulesBatch(kernel, rulesMem, bestMem uintptr, local uint64, slot int, b batch, nrules int, t0, t1, t2, t3 uint32) (int32, error) {
	s := &g.slots[slot]
	n := len(b.lengths)
	if len(b.text) > 0 {
		if err := g.writeBlocking(g.queue, s.textMem, b.text); err != nil {
			return 0, err
		}
	}
	offBytes := fillU32(s.offU32, b.offsets)
	lenBytes := fillU32(s.lenU32, b.lengths)
	if err := g.writeBlocking(g.queue, s.offMem, offBytes); err != nil {
		return 0, err
	}
	if err := g.writeBlocking(g.queue, s.lenMem, lenBytes); err != nil {
		return 0, err
	}
	none := ruleBestNone
	if err := g.writeBlocking(g.queue, bestMem, unsafe.Slice((*byte)(unsafe.Pointer(&none)), 4)); err != nil {
		return 0, err
	}
	if err := g.bindRules(kernel, s, rulesMem, bestMem, uint32(n), uint32(nrules), t0, t1, t2, t3); err != nil {
		return 0, err
	}
	pairs := uint64(n) * uint64(nrules)
	threads := pairs
	const maxThreads = 8 << 20
	if threads > maxThreads {
		threads = maxThreads
	}
	if threads < 1 {
		threads = 1
	}
	gw := roundUp(threads, local)
	var ev uintptr
	st := g.api.enqueueNDRange(g.queue, kernel, 1, nil, unsafe.Pointer(&gw), unsafe.Pointer(&local), 0, nil, unsafe.Pointer(&ev))
	runtime.KeepAlive(&gw)
	runtime.KeepAlive(&local)
	if st == clInvalidWorkGroup {
		st = g.api.enqueueNDRange(g.queue, kernel, 1, nil, unsafe.Pointer(&gw), nil, 0, nil, unsafe.Pointer(&ev))
		runtime.KeepAlive(&gw)
	}
	if st != clSuccess {
		return 0, clStatus("clEnqueueNDRangeKernel", st)
	}
	var out int32
	var rev uintptr
	st = g.api.enqueueReadBuffer(g.queue, bestMem, 0, 0, 4, unsafe.Pointer(&out), 1, unsafe.Pointer(&ev), unsafe.Pointer(&rev))
	g.releaseInflight(ev)
	if st != clSuccess {
		return 0, clStatus("clEnqueueReadBuffer", st)
	}
	st = g.api.waitForEvents(1, &rev)
	g.releaseInflight(rev)
	runtime.KeepAlive(offBytes)
	runtime.KeepAlive(lenBytes)
	runtime.KeepAlive(b.text)
	runtime.KeepAlive(&none)
	runtime.KeepAlive(&out)
	if st != clSuccess {
		return 0, clStatus("clWaitForEvents", st)
	}
	return out, nil
}

func (g *gpuDevice) bindRules(kernel uintptr, s *gpuSlot, rulesMem, bestMem uintptr, nwords, nrules, t0, t1, t2, t3 uint32) error {
	if err := g.setMem(kernel, 0, s.textMem); err != nil {
		return err
	}
	if err := g.setMem(kernel, 1, s.offMem); err != nil {
		return err
	}
	if err := g.setMem(kernel, 2, s.lenMem); err != nil {
		return err
	}
	if err := g.setUint(kernel, 3, nwords); err != nil {
		return err
	}
	if err := g.setMem(kernel, 4, rulesMem); err != nil {
		return err
	}
	if err := g.setUint(kernel, 5, nrules); err != nil {
		return err
	}
	if err := g.setUint(kernel, 6, t0); err != nil {
		return err
	}
	if err := g.setUint(kernel, 7, t1); err != nil {
		return err
	}
	if err := g.setUint(kernel, 8, t2); err != nil {
		return err
	}
	if err := g.setUint(kernel, 9, t3); err != nil {
		return err
	}
	return g.setMem(kernel, 10, bestMem)
}

func (g *gpuDevice) writeBlocking(queue, mem uintptr, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	st := g.api.enqueueWriteBuffer(queue, mem, 1, 0, uintptr(len(data)), unsafe.Pointer(&data[0]), 0, nil, nil)
	runtime.KeepAlive(data)
	if st != clSuccess {
		return clStatus("clEnqueueWriteBuffer", st)
	}
	return nil
}

func (g *gpuDevice) kernelWorkGroup(kernel uintptr) (uint64, error) {
	var sz uintptr
	st := g.api.getKernelWorkGroupInfo(kernel, g.device, clKernelWorkGroupSize, 0, nil, &sz)
	if st != clSuccess {
		return 0, clStatus("clGetKernelWorkGroupInfo", st)
	}
	buf := make([]byte, sz)
	st = g.api.getKernelWorkGroupInfo(kernel, g.device, clKernelWorkGroupSize, sz, unsafe.Pointer(&buf[0]), nil)
	if st != clSuccess {
		return 0, clStatus("clGetKernelWorkGroupInfo", st)
	}
	switch len(buf) {
	case 4:
		return uint64(binary.LittleEndian.Uint32(buf)), nil
	case 8:
		return binary.LittleEndian.Uint64(buf), nil
	default:
		return 0, fmt.Errorf("kernel info size %d", len(buf))
	}
}

func binaryLE(b []byte) uint32 {
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}
