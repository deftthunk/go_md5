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
var kernelSource string

const (
	gpuBatchStrings = 65536
	gpuBatchBytes   = 32 << 20
)

type gpuDevice struct {
	api      *clAPI
	device   uintptr
	ctx      uintptr
	queue    uintptr
	program  uintptr
	kernel   uintptr
	textMem  uintptr
	offMem   uintptr
	lenMem   uintptr
	flagMem  uintptr
	local    uint64
	maxStrs  int
	maxBytes int
	name     string
	flags    []byte
	zeros    []byte
	t0       uint32
	t1       uint32
	t2       uint32
	t3       uint32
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
	if err := g.build(); err != nil {
		return err
	}
	var kcode int32
	g.kernel = g.api.createKernel(g.program, "md5_scan", &kcode)
	if g.kernel == 0 || kcode != clSuccess {
		if kcode == clSuccess {
			kcode = -1
		}
		return clStatus("clCreateKernel", kcode)
	}
	local, err := g.pickLocal()
	if err != nil {
		return err
	}
	g.local = local

	maxBytes := gpuBatchBytes
	if info.maxAlloc/4 < uint64(maxBytes) {
		maxBytes = int(info.maxAlloc / 4)
	}
	if maxBytes < 64 {
		return fmt.Errorf("OpenCL max allocation %d is too small", info.maxAlloc)
	}
	maxStrs := gpuBatchStrings
	// Flag buffer plus two uint32 arrays must fit comfortably.
	for maxStrs > 1 && uint64(maxStrs)*9 > uint64(maxBytes) {
		maxStrs /= 2
	}
	g.maxBytes = maxBytes
	g.maxStrs = maxStrs

	if err := g.allocBuffers(); err != nil {
		return err
	}
	return g.setStaticArgs()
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

func (g *gpuDevice) pickLocal() (uint64, error) {
	maxWG, err := g.kernelScalar(clKernelWorkGroupSize)
	if err != nil {
		return 0, err
	}
	mult, err := g.kernelScalar(clKernelPreferredMult)
	if err != nil || mult == 0 {
		mult = 1
	}
	if maxWG == 0 {
		maxWG = 1
	}
	local := uint64(64)
	if local > maxWG {
		local = maxWG
	}
	local = local / mult * mult
	if local == 0 {
		if mult <= maxWG {
			local = mult
		} else {
			local = maxWG
		}
	}
	if local == 0 {
		local = 1
	}
	return local, nil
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

func (g *gpuDevice) allocBuffers() error {
	var err error
	g.textMem, err = g.buffer(clMemReadOnly, uintptr(g.maxBytes))
	if err != nil {
		return err
	}
	g.offMem, err = g.buffer(clMemReadOnly, uintptr(g.maxStrs*4))
	if err != nil {
		return err
	}
	g.lenMem, err = g.buffer(clMemReadOnly, uintptr(g.maxStrs*4))
	if err != nil {
		return err
	}
	flagBytes := roundUp(uint64(g.maxStrs), g.local)
	g.flagMem, err = g.buffer(clMemWriteOnly, uintptr(flagBytes))
	if err != nil {
		return err
	}
	g.flags = make([]byte, flagBytes)
	g.zeros = make([]byte, flagBytes)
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

func (g *gpuDevice) setStaticArgs() error {
	if err := g.setMem(0, g.textMem); err != nil {
		return err
	}
	if err := g.setMem(1, g.offMem); err != nil {
		return err
	}
	if err := g.setMem(2, g.lenMem); err != nil {
		return err
	}
	if err := g.setMem(8, g.flagMem); err != nil {
		return err
	}
	return nil
}

func (g *gpuDevice) setMem(index uint32, mem uintptr) error {
	sz := unsafe.Sizeof(mem)
	st := g.api.setKernelArg(g.kernel, index, sz, unsafe.Pointer(&mem))
	runtime.KeepAlive(&mem)
	return clStatus("clSetKernelArg", st)
}

func (g *gpuDevice) setUint(index uint32, v uint32) error {
	st := g.api.setKernelArg(g.kernel, index, 4, unsafe.Pointer(&v))
	runtime.KeepAlive(&v)
	return clStatus("clSetKernelArg", st)
}

func (g *gpuDevice) setTarget(ref [16]byte) error {
	g.t0 = binary.LittleEndian.Uint32(ref[0:4])
	g.t1 = binary.LittleEndian.Uint32(ref[4:8])
	g.t2 = binary.LittleEndian.Uint32(ref[8:12])
	g.t3 = binary.LittleEndian.Uint32(ref[12:16])
	if err := g.setUint(4, g.t0); err != nil {
		return err
	}
	if err := g.setUint(5, g.t1); err != nil {
		return err
	}
	if err := g.setUint(6, g.t2); err != nil {
		return err
	}
	return g.setUint(7, g.t3)
}

func (g *gpuDevice) search(next func() (batch, error), ref [16]byte, prog *progress) (string, bool, error) {
	if err := g.setTarget(ref); err != nil {
		return "", false, err
	}
	for {
		b, err := next()
		if err != nil {
			return "", false, err
		}
		if len(b.strs) == 0 {
			return "", false, nil
		}
		match, ok, err := g.hashBatch(b, ref, prog)
		if err != nil {
			return "", false, err
		}
		if ok {
			return match, true, nil
		}
	}
}

func (g *gpuDevice) hashBatch(b batch, ref [16]byte, prog *progress) (string, bool, error) {
	n := len(b.strs)
	if n == 0 {
		return "", false, nil
	}
	if n > g.maxStrs {
		return "", false, fmt.Errorf("batch of %d strings exceeds GPU limit %d", n, g.maxStrs)
	}
	if len(b.text) > g.maxBytes {
		return "", false, fmt.Errorf("batch of %d bytes exceeds GPU limit %d", len(b.text), g.maxBytes)
	}
	if err := g.write(g.offMem, uint32Bytes(b.offsets)); err != nil {
		return "", false, err
	}
	if err := g.write(g.lenMem, uint32Bytes(b.lengths)); err != nil {
		return "", false, err
	}
	if len(b.text) > 0 {
		if err := g.write(g.textMem, b.text); err != nil {
			return "", false, err
		}
	}
	if err := g.write(g.flagMem, g.zeros[:n]); err != nil {
		return "", false, err
	}
	if err := g.setUint(3, uint32(n)); err != nil {
		return "", false, err
	}
	global := roundUp(uint64(n), g.local)
	if err := g.launch(global); err != nil {
		return "", false, err
	}
	if err := g.read(g.flagMem, g.flags[:n]); err != nil {
		return "", false, err
	}
	if prog != nil {
		prog.add(uint64(n))
	}
	for i, flag := range g.flags[:n] {
		if flag == 0 {
			continue
		}
		if confirm(b.strs[i], ref) {
			return b.strs[i], true, nil
		}
	}
	return "", false, nil
}

func (g *gpuDevice) launch(global uint64) error {
	gw := global
	lw := g.local
	st := g.api.enqueueNDRange(g.queue, g.kernel, 1, nil, unsafe.Pointer(&gw), unsafe.Pointer(&lw), 0, nil, nil)
	runtime.KeepAlive(&gw)
	runtime.KeepAlive(&lw)
	if st == clInvalidWorkGroup {
		st = g.api.enqueueNDRange(g.queue, g.kernel, 1, nil, unsafe.Pointer(&gw), nil, 0, nil, nil)
		runtime.KeepAlive(&gw)
	}
	return clStatus("clEnqueueNDRangeKernel", st)
}

func (g *gpuDevice) write(mem uintptr, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	st := g.api.enqueueWriteBuffer(g.queue, mem, clTrue, 0, uintptr(len(data)), unsafe.Pointer(&data[0]), 0, nil, nil)
	runtime.KeepAlive(data)
	return clStatus("clEnqueueWriteBuffer", st)
}

func (g *gpuDevice) read(mem uintptr, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	st := g.api.enqueueReadBuffer(g.queue, mem, clTrue, 0, uintptr(len(data)), unsafe.Pointer(&data[0]), 0, nil, nil)
	runtime.KeepAlive(data)
	return clStatus("clEnqueueReadBuffer", st)
}

func (g *gpuDevice) Close() {
	if g == nil || g.api == nil {
		return
	}
	if g.flagMem != 0 {
		g.api.releaseMem(g.flagMem)
	}
	if g.lenMem != 0 {
		g.api.releaseMem(g.lenMem)
	}
	if g.offMem != 0 {
		g.api.releaseMem(g.offMem)
	}
	if g.textMem != 0 {
		g.api.releaseMem(g.textMem)
	}
	if g.kernel != 0 {
		g.api.releaseKernel(g.kernel)
	}
	if g.program != 0 {
		g.api.releaseProgram(g.program)
	}
	if g.queue != 0 {
		g.api.releaseQueue(g.queue)
	}
	if g.ctx != 0 {
		g.api.releaseContext(g.ctx)
	}
}

func uint32Bytes(v []uint32) []byte {
	if len(v) == 0 {
		return nil
	}
	return unsafe.Slice((*byte)(unsafe.Pointer(&v[0])), len(v)*4)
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
