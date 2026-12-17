//go:build amd64

package main

import (
	_ "embed"
	"encoding/binary"
	"fmt"
	"runtime"
	"unsafe"
)

//go:embed md5.cl
var md5Kernel string

//go:embed rules.cl
var rulesKernel string

var kernelSource = md5Kernel + "\n" + rulesKernel

type gpuSlot struct {
	textMem uintptr
	offMem  uintptr
	lenMem  uintptr
	flagMem uintptr
	kernel  uintptr
	shortK  uintptr
	flags   []byte
	offU32  []uint32
	lenU32  []uint32
}

type gpuDevice struct {
	api         *clAPI
	device      uintptr
	info        clDeviceInfo
	ctx         uintptr
	queue       uintptr
	copyQ       uintptr
	program     uintptr
	kernel      uintptr
	shortKernel uintptr
	slots       []gpuSlot
	local       uint64
	maxStrs     int
	maxBytes    int
	name        string
	t0          uint32
	t1          uint32
	t2          uint32
	t3          uint32
}

func listGPUs(libOverride string) ([]clDeviceInfo, error) {
	api, err := loadOpenCL(libOverride)
	if err != nil {
		return nil, err
	}
	return api.gpus()
}

func openGPU(libOverride string, index int) (*gpuDevice, error) {
	api, err := loadOpenCL(libOverride)
	if err != nil {
		return nil, err
	}
	devs, err := api.gpus()
	if err != nil {
		return nil, err
	}
	if len(devs) == 0 {
		return nil, fmt.Errorf("no OpenCL GPU devices")
	}
	if index < 0 || index >= len(devs) {
		return nil, fmt.Errorf("GPU index %d out of range (have %d)", index, len(devs))
	}
	info := devs[index]
	g := &gpuDevice{api: api, device: info.id, name: info.name}
	if err := g.init(info); err != nil {
		g.Close()
		return nil, err
	}
	return g, nil
}

func (g *gpuDevice) init(info clDeviceInfo) error {
	var errcode int32
	dev := g.device
	g.ctx = g.api.createContext(nil, 1, &dev, nil, nil, &errcode)
	if g.ctx == 0 || errcode != clSuccess {
		if errcode == clSuccess {
			errcode = -1
		}
		return clStatus("clCreateContext", errcode)
	}
	if err := g.makeQueue(); err != nil {
		return err
	}
	g.info = info
	if !g.tryLoadBinary() {
		if err := g.build(); err != nil {
			return err
		}
		g.saveBinary()
	}
	var kcode int32
	g.kernel = g.api.createKernel(g.program, "md5_scan", &kcode)
	if g.kernel == 0 || kcode != clSuccess {
		if kcode == clSuccess {
			kcode = -1
		}
		return clStatus("clCreateKernel", kcode)
	}
	g.info = info
	g.name = info.name
	if err := g.makeCopyQueue(); err != nil {
		g.copyQ = g.queue
	}
	kcode = 0
	g.shortKernel = g.api.createKernel(g.program, "md5_scan1", &kcode)
	if g.shortKernel == 0 || kcode != clSuccess {
		g.shortKernel = 0
	}
	local, err := g.pickLocal(!info.unified)
	if err != nil {
		return err
	}
	g.local = local
	maxBytes, maxStrs, slots := gpuBatchPlan(info.unified, info.globalMem, info.maxAlloc)
	if maxBytes < 64 || maxStrs < 1 {
		return fmt.Errorf("OpenCL max allocation %d is too small", info.maxAlloc)
	}
	g.maxBytes = maxBytes
	g.maxStrs = maxStrs
	if err := g.allocSlots(slots); err != nil {
		return err
	}
	return nil
}

func (g *gpuDevice) makeQueue() error {
	var errcode int32
	if g.api.createQueue != nil {
		g.queue = g.api.createQueue(g.ctx, g.device, 0, &errcode)
		if g.queue != 0 && errcode == clSuccess {
			return nil
		}
	}
	if g.api.hasQueueWithProps {
		errcode = 0
		g.queue = g.api.createQueueWithProps(g.ctx, g.device, nil, &errcode)
		if g.queue != 0 && errcode == clSuccess {
			return nil
		}
		return clStatus("clCreateCommandQueueWithProperties", errcode)
	}
	if errcode == clSuccess {
		errcode = -1
	}
	return clStatus("clCreateCommandQueue", errcode)
}

func (g *gpuDevice) build() error {
	src := kernelSource
	data := unsafe.StringData(src)
	length := uintptr(len(src))
	var errcode int32
	g.program = g.api.createProgramWithSource(g.ctx, 1, &data, &length, &errcode)
	runtime.KeepAlive(src)
	if g.program == 0 || errcode != clSuccess {
		if errcode == clSuccess {
			errcode = -1
		}
		return clStatus("clCreateProgramWithSource", errcode)
	}
	dev := g.device
	st := g.api.buildProgram(g.program, 1, &dev, "-cl-std=CL1.2", nil, nil)
	if st != clSuccess {
		st = g.api.buildProgram(g.program, 1, &dev, "", nil, nil)
	}
	if st != clSuccess {
		log := g.buildLog()
		if log != "" {
			return fmt.Errorf("%w: %s", clStatus("clBuildProgram", st), truncate(log, 4096))
		}
		return clStatus("clBuildProgram", st)
	}
	return nil
}

func (g *gpuDevice) buildLog() string {
	var sz uintptr
	st := g.api.getProgramBuildInfo(g.program, g.device, clProgramBuildLog, 0, nil, &sz)
	if st != clSuccess || sz == 0 {
		return ""
	}
	buf := make([]byte, sz)
	st = g.api.getProgramBuildInfo(g.program, g.device, clProgramBuildLog, sz, unsafe.Pointer(&buf[0]), nil)
	if st != clSuccess {
		return ""
	}
	return cString(buf)
}

func (g *gpuDevice) makeCopyQueue() error {
	var errcode int32
	if g.api.createQueue != nil {
		g.copyQ = g.api.createQueue(g.ctx, g.device, 0, &errcode)
		if g.copyQ != 0 && errcode == clSuccess {
			return nil
		}
	}
	if g.api.hasQueueWithProps {
		errcode = 0
		g.copyQ = g.api.createQueueWithProps(g.ctx, g.device, nil, &errcode)
		if g.copyQ != 0 && errcode == clSuccess {
			return nil
		}
	}
	g.copyQ = g.queue
	return nil
}

func (g *gpuDevice) pickLocal(discrete bool) (uint64, error) {
	maxWG, err := g.kernelScalar(clKernelWorkGroupSize)
	if err != nil {
		return 0, err
	}
	mult, err := g.kernelScalar(clKernelPreferredMult)
	if err != nil || mult == 0 {
		mult = 1
	}
	return pickLocalSize(maxWG, mult, discrete), nil
}

func (g *gpuDevice) kernelScalar(param uint32) (uint64, error) {
	var sz uintptr
	st := g.api.getKernelWorkGroupInfo(g.kernel, g.device, param, 0, nil, &sz)
	if st != clSuccess {
		return 0, clStatus("clGetKernelWorkGroupInfo", st)
	}
	buf := make([]byte, sz)
	st = g.api.getKernelWorkGroupInfo(g.kernel, g.device, param, sz, unsafe.Pointer(&buf[0]), nil)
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

func (g *gpuDevice) allocSlots(n int) error {
	if n < 1 {
		n = 1
	}
	flagBytes := roundUp(uint64(g.maxStrs), g.local)
	g.slots = make([]gpuSlot, n)
	for i := range g.slots {
		var err error
		g.slots[i].textMem, err = g.buffer(clMemReadOnly, uintptr(g.maxBytes))
		if err != nil {
			return err
		}
		g.slots[i].offMem, err = g.buffer(clMemReadOnly, uintptr(g.maxStrs*4))
		if err != nil {
			return err
		}
		g.slots[i].lenMem, err = g.buffer(clMemReadOnly, uintptr(g.maxStrs*4))
		if err != nil {
			return err
		}
		g.slots[i].flagMem, err = g.buffer(clMemWriteOnly, uintptr(flagBytes))
		if err != nil {
			return err
		}
		g.slots[i].flags = make([]byte, flagBytes)
		g.slots[i].offU32 = make([]uint32, g.maxStrs)
		g.slots[i].lenU32 = make([]uint32, g.maxStrs)
		var kcode int32
		g.slots[i].kernel = g.api.createKernel(g.program, "md5_scan", &kcode)
		if g.slots[i].kernel == 0 || kcode != clSuccess {
			return clStatus("clCreateKernel", kcode)
		}
		kcode = 0
		g.slots[i].shortK = g.api.createKernel(g.program, "md5_scan1", &kcode)
		if g.slots[i].shortK == 0 || kcode != clSuccess {
			g.slots[i].shortK = 0
		}
		if err = g.bindSlot(g.slots[i].kernel, i); err != nil {
			return err
		}
		if g.slots[i].shortK != 0 {
			if err = g.bindSlot(g.slots[i].shortK, i); err != nil {
				return err
			}
		}
	}
	return nil
}

func (g *gpuDevice) buffer(flags uint64, size uintptr) (uintptr, error) {
	var errcode int32
	mem := g.api.createBuffer(g.ctx, flags, size, nil, &errcode)
	if mem == 0 || errcode != clSuccess {
		if errcode == clSuccess {
			errcode = -1
		}
		return 0, clStatus("clCreateBuffer", errcode)
	}
	return mem, nil
}

func (g *gpuDevice) setMem(kernel uintptr, index uint32, mem uintptr) error {
	sz := unsafe.Sizeof(mem)
	st := g.api.setKernelArg(kernel, index, sz, unsafe.Pointer(&mem))
	runtime.KeepAlive(&mem)
	return clStatus("clSetKernelArg", st)
}

func (g *gpuDevice) setUint(kernel uintptr, index uint32, v uint32) error {
	st := g.api.setKernelArg(kernel, index, 4, unsafe.Pointer(&v))
	runtime.KeepAlive(&v)
	return clStatus("clSetKernelArg", st)
}

func (g *gpuDevice) bindSlot(kernel uintptr, slot int) error {
	s := &g.slots[slot]
	if err := g.setMem(kernel, 0, s.textMem); err != nil {
		return err
	}
	if err := g.setMem(kernel, 1, s.offMem); err != nil {
		return err
	}
	if err := g.setMem(kernel, 2, s.lenMem); err != nil {
		return err
	}
	return g.setMem(kernel, 8, s.flagMem)
}

func (g *gpuDevice) setTarget(ref [16]byte) error {
	g.t0 = binary.LittleEndian.Uint32(ref[0:4])
	g.t1 = binary.LittleEndian.Uint32(ref[4:8])
	g.t2 = binary.LittleEndian.Uint32(ref[8:12])
	g.t3 = binary.LittleEndian.Uint32(ref[12:16])
	for i := range g.slots {
		for _, kernel := range []uintptr{g.slots[i].kernel, g.slots[i].shortK} {
			if kernel == 0 {
				continue
			}
			if err := g.setUint(kernel, 4, g.t0); err != nil {
				return err
			}
			if err := g.setUint(kernel, 5, g.t1); err != nil {
				return err
			}
			if err := g.setUint(kernel, 6, g.t2); err != nil {
				return err
			}
			if err := g.setUint(kernel, 7, g.t3); err != nil {
				return err
			}
		}
	}
	return nil
}

func (g *gpuDevice) search(next func() (batch, error), ref [16]byte, prog *progress) (string, bool, error) {
	if err := g.setTarget(ref); err != nil {
		return "", false, err
	}
	type inflight struct {
		b    batch
		read uintptr
		slot int
		live bool
	}
	launch := func(slot int, b batch) (inflight, error) {
		ev, err := g.enqueueSlot(slot, b)
		if err != nil {
			return inflight{}, err
		}
		return inflight{b: b, read: ev, slot: slot, live: true}, nil
	}
	b, err := next()
	if err != nil {
		return "", false, err
	}
	if len(b.lengths) == 0 {
		return "", false, nil
	}
	cur, err := launch(0, b)
	if err != nil {
		return "", false, err
	}
	slot := 1 % len(g.slots)
	for {
		b, err = next()
		if err != nil {
			g.finishSlot(cur.slot, cur.b, cur.read, ref, nil)
			return "", false, err
		}
		var nxt inflight
		if len(b.lengths) > 0 {
			// Queue the next copy while cur is still running.
			nxt, err = launch(slot, b)
			if err != nil {
				g.finishSlot(cur.slot, cur.b, cur.read, ref, nil)
				return "", false, err
			}
			slot++
			if slot >= len(g.slots) {
				slot = 0
			}
		}
		match, ok, ferr := g.finishSlot(cur.slot, cur.b, cur.read, ref, prog)
		if ferr != nil {
			if nxt.live {
				g.finishSlot(nxt.slot, nxt.b, nxt.read, ref, nil)
			}
			return "", false, ferr
		}
		if ok {
			if nxt.live {
				g.finishSlot(nxt.slot, nxt.b, nxt.read, ref, nil)
			}
			return match, true, nil
		}
		if !nxt.live {
			return "", false, nil
		}
		cur = nxt
	}
}

func (g *gpuDevice) releaseInflight(ev uintptr) {
	if ev != 0 && g.api.releaseEvent != nil {
		g.api.releaseEvent(ev)
	}
}

func (g *gpuDevice) enqueueSlot(slot int, b batch) (uintptr, error) {
	s := &g.slots[slot]
	n := len(b.lengths)
	if n > len(s.offU32) || len(b.text) > g.maxBytes {
		return 0, fmt.Errorf("batch exceeds GPU slot capacity")
	}
	kernel := s.kernel
	if s.shortK != 0 && batchIsShort(b) {
		kernel = s.shortK
	}
	if err := g.setUint(kernel, 3, uint32(n)); err != nil {
		return 0, err
	}
	var waits [3]uintptr
	nwait := 0
	if len(b.text) > 0 {
		ev, err := g.writeAsync(g.copyQ, s.textMem, b.text)
		if err != nil {
			return 0, err
		}
		waits[nwait] = ev
		nwait++
	}
	offBytes := fillU32(s.offU32, b.offsets)
	lenBytes := fillU32(s.lenU32, b.lengths)
	ev, err := g.writeAsync(g.copyQ, s.offMem, offBytes)
	if err != nil {
		return 0, err
	}
	waits[nwait] = ev
	nwait++
	ev, err = g.writeAsync(g.copyQ, s.lenMem, lenBytes)
	if err != nil {
		return 0, err
	}
	waits[nwait] = ev
	nwait++
	kEv, err := g.launchWait(g.queue, kernel, uint64(n), waits[:nwait])
	for _, w := range waits[:nwait] {
		g.releaseInflight(w)
	}
	if err != nil {
		return 0, err
	}
	readEv, err := g.readAsync(g.copyQ, s.flagMem, s.flags[:n], kEv)
	g.releaseInflight(kEv)
	if err != nil {
		return 0, err
	}
	runtime.KeepAlive(offBytes)
	runtime.KeepAlive(lenBytes)
	runtime.KeepAlive(b.text)
	return readEv, nil
}

func (g *gpuDevice) finishSlot(slot int, b batch, readEv uintptr, ref [16]byte, prog *progress) (string, bool, error) {
	if readEv != 0 {
		st := g.api.waitForEvents(1, &readEv)
		g.releaseInflight(readEv)
		if st != clSuccess {
			return "", false, clStatus("clWaitForEvents", st)
		}
	}
	n := len(b.lengths)
	flags := g.slots[slot].flags[:n]
	if prog != nil {
		prog.add(uint64(n))
	}
	for i, flag := range flags {
		if flag == 0 {
			continue
		}
		line := b.line(i)
		if confirmBytes(line, ref) {
			return string(line), true, nil
		}
	}
	return "", false, nil
}

func batchIsShort(b batch) bool {
	for _, n := range b.lengths {
		if n > md5x8MaxLen {
			return false
		}
	}
	return true
}

func (g *gpuDevice) writeAsync(queue, mem uintptr, data []byte) (uintptr, error) {
	if len(data) == 0 {
		return 0, nil
	}
	var ev uintptr
	st := g.api.enqueueWriteBuffer(queue, mem, 0, 0, uintptr(len(data)), unsafe.Pointer(&data[0]), 0, nil, unsafe.Pointer(&ev))
	runtime.KeepAlive(data)
	if st != clSuccess {
		return 0, clStatus("clEnqueueWriteBuffer", st)
	}
	return ev, nil
}

func (g *gpuDevice) readAsync(queue, mem uintptr, data []byte, wait uintptr) (uintptr, error) {
	if len(data) == 0 {
		return 0, nil
	}
	var ev uintptr
	nwait := uint32(0)
	var waitPtr unsafe.Pointer
	if wait != 0 {
		nwait = 1
		waitPtr = unsafe.Pointer(&wait)
	}
	st := g.api.enqueueReadBuffer(queue, mem, 0, 0, uintptr(len(data)), unsafe.Pointer(&data[0]), nwait, waitPtr, unsafe.Pointer(&ev))
	runtime.KeepAlive(data)
	runtime.KeepAlive(wait)
	if st != clSuccess {
		return 0, clStatus("clEnqueueReadBuffer", st)
	}
	return ev, nil
}

func (g *gpuDevice) launchWait(queue, kernel uintptr, n uint64, waits []uintptr) (uintptr, error) {
	gw := roundUp(n, g.local)
	lw := g.local
	var ev uintptr
	nwait := uint32(len(waits))
	var waitPtr unsafe.Pointer
	if nwait > 0 {
		waitPtr = unsafe.Pointer(&waits[0])
	}
	st := g.api.enqueueNDRange(queue, kernel, 1, nil, unsafe.Pointer(&gw), unsafe.Pointer(&lw), nwait, waitPtr, unsafe.Pointer(&ev))
	runtime.KeepAlive(&gw)
	runtime.KeepAlive(&lw)
	runtime.KeepAlive(waits)
	if st == clInvalidWorkGroup {
		st = g.api.enqueueNDRange(queue, kernel, 1, nil, unsafe.Pointer(&gw), nil, nwait, waitPtr, unsafe.Pointer(&ev))
		runtime.KeepAlive(&gw)
		runtime.KeepAlive(waits)
	}
	if st != clSuccess {
		return 0, clStatus("clEnqueueNDRangeKernel", st)
	}
	return ev, nil
}

func fillU32(dst []uint32, src []int) []byte {
	for i, n := range src {
		dst[i] = uint32(n)
	}
	if len(src) == 0 {
		return nil
	}
	return unsafe.Slice((*byte)(unsafe.Pointer(&dst[0])), len(src)*4)
}

func (g *gpuDevice) Close() {
	if g == nil || g.api == nil {
		return
	}
	for i := range g.slots {
		if g.slots[i].flagMem != 0 {
			g.api.releaseMem(g.slots[i].flagMem)
		}
		if g.slots[i].lenMem != 0 {
			g.api.releaseMem(g.slots[i].lenMem)
		}
		if g.slots[i].offMem != 0 {
			g.api.releaseMem(g.slots[i].offMem)
		}
		if g.slots[i].textMem != 0 {
			g.api.releaseMem(g.slots[i].textMem)
		}
	}
	for i := range g.slots {
		if g.slots[i].shortK != 0 {
			g.api.releaseKernel(g.slots[i].shortK)
		}
		if g.slots[i].kernel != 0 {
			g.api.releaseKernel(g.slots[i].kernel)
		}
	}
	if g.shortKernel != 0 {
		g.api.releaseKernel(g.shortKernel)
	}
	if g.kernel != 0 {
		g.api.releaseKernel(g.kernel)
	}
	if g.program != 0 {
		g.api.releaseProgram(g.program)
	}
	if g.copyQ != 0 && g.copyQ != g.queue {
		g.api.releaseQueue(g.copyQ)
	}
	if g.queue != 0 {
		g.api.releaseQueue(g.queue)
	}
	if g.ctx != 0 {
		g.api.releaseContext(g.ctx)
	}
}

func roundUp(n, multiple uint64) uint64 {
	if multiple == 0 {
		return n
	}
	return (n + multiple - 1) / multiple * multiple
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
