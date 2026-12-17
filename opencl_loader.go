//go:build amd64

package main

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
	"unsafe"

	"github.com/ebitengine/purego"
)

const (
	clSuccess          int32 = 0
	clDeviceNotFound   int32 = -1
	clInvalidWorkGroup int32 = -54
	clBuildProgramFail int32 = -11

	clDeviceTypeGPU       uint64 = 1 << 2
	clMemReadWrite        uint64 = 1 << 0
	clMemReadOnly         uint64 = 1 << 2
	clMemWriteOnly        uint64 = 1 << 1
	clTrue                uint32 = 1
	clDeviceType          uint32 = 0x1000
	clDeviceAvailable     uint32 = 0x1027
	clDeviceMaxWorkGroup  uint32 = 0x1004
	clDeviceMaxMemAlloc   uint32 = 0x1010
	clDeviceEndianLittle  uint32 = 0x1041
	clDeviceName          uint32 = 0x102B
	clDeviceVendor        uint32 = 0x102C
	clDeviceVersion       uint32 = 0x102F
	clDriverVersion       uint32 = 0x102D
	clDeviceMaxCompute    uint32 = 0x1002
	clDeviceGlobalMem     uint32 = 0x101F
	clDeviceUnifiedMem    uint32 = 0x1037
	clProgramBuildLog     uint32 = 0x1183
	clProgramBinarySizes  uint32 = 0x1165
	clProgramBinaries     uint32 = 0x1166
	clKernelWorkGroupSize uint32 = 0x11B0
	clKernelPreferredMult uint32 = 0x11B3
	clPlatformNotFoundKHR int32  = -1001
)

type clAPI struct {
	lib uintptr

	getPlatformIDs          func(numEntries uint32, platforms *uintptr, numPlatforms *uint32) int32
	getPlatformInfo         func(platform uintptr, param uint32, size uintptr, value unsafe.Pointer, ret *uintptr) int32
	getDeviceIDs            func(platform uintptr, devType uint64, numEntries uint32, devices *uintptr, numDevices *uint32) int32
	getDeviceInfo           func(device uintptr, param uint32, size uintptr, value unsafe.Pointer, ret *uintptr) int32
	createContext           func(props unsafe.Pointer, numDevices uint32, devices *uintptr, notify unsafe.Pointer, user unsafe.Pointer, errcode *int32) uintptr
	createQueue             func(ctx uintptr, device uintptr, props uint64, errcode *int32) uintptr
	createQueueWithProps    func(ctx uintptr, device uintptr, props unsafe.Pointer, errcode *int32) uintptr
	createProgramWithSource func(ctx uintptr, count uint32, strings **byte, lengths *uintptr, errcode *int32) uintptr
	buildProgram            func(program uintptr, numDevices uint32, devices *uintptr, options string, notify unsafe.Pointer, user unsafe.Pointer) int32
	getProgramBuildInfo     func(program uintptr, device uintptr, param uint32, size uintptr, value unsafe.Pointer, ret *uintptr) int32
	getProgramInfo          func(program uintptr, param uint32, size uintptr, value unsafe.Pointer, ret *uintptr) int32
	createProgramWithBinary func(ctx uintptr, numDevices uint32, devices *uintptr, lengths *uintptr, binaries *unsafe.Pointer, binaryStatus *int32, errcode *int32) uintptr
	createKernel            func(program uintptr, name string, errcode *int32) uintptr
	createBuffer            func(ctx uintptr, flags uint64, size uintptr, host unsafe.Pointer, errcode *int32) uintptr
	enqueueWriteBuffer      func(queue uintptr, buffer uintptr, blocking uint32, offset uintptr, size uintptr, ptr unsafe.Pointer, nwait uint32, wait unsafe.Pointer, event unsafe.Pointer) int32
	enqueueReadBuffer       func(queue uintptr, buffer uintptr, blocking uint32, offset uintptr, size uintptr, ptr unsafe.Pointer, nwait uint32, wait unsafe.Pointer, event unsafe.Pointer) int32
	setKernelArg            func(kernel uintptr, index uint32, size uintptr, value unsafe.Pointer) int32
	enqueueNDRange          func(queue uintptr, kernel uintptr, workDim uint32, offset unsafe.Pointer, global unsafe.Pointer, local unsafe.Pointer, nwait uint32, wait unsafe.Pointer, event unsafe.Pointer) int32
	waitForEvents           func(n uint32, events *uintptr) int32
	releaseEvent            func(event uintptr) int32
	getKernelWorkGroupInfo  func(kernel uintptr, device uintptr, param uint32, size uintptr, value unsafe.Pointer, ret *uintptr) int32
	releaseMem              func(mem uintptr) int32
	releaseKernel           func(kernel uintptr) int32
	releaseProgram          func(program uintptr) int32
	releaseQueue            func(queue uintptr) int32
	releaseContext          func(ctx uintptr) int32

	hasQueueWithProps bool
	hasBinary         bool
}

type clDeviceInfo struct {
	id           uintptr
	name         string
	vendor       string
	version      string
	driver       string
	maxWorkGroup uintptr
	maxAlloc     uint64
	globalMem    uint64
	computeUnits int
	unified      bool
}

func loadOpenCL(override string) (*clAPI, error) {
	names := openCLLibNames()
	if override != "" {
		names = []string{override}
	}
	var tried []string
	for _, name := range names {
		handle, err := openLibrary(name)
		if err != nil {
			tried = append(tried, err.Error())
			continue
		}
		api, err := bindAPI(handle)
		if err != nil {
			return nil, err
		}
		return api, nil
	}
	return nil, fmt.Errorf("%s", strings.Join(tried, "; "))
}

func bindAPI(handle uintptr) (*clAPI, error) {
	api := &clAPI{lib: handle}
	required := []struct {
		name string
		fn   any
	}{
		{"clGetPlatformIDs", &api.getPlatformIDs},
		{"clGetPlatformInfo", &api.getPlatformInfo},
		{"clGetDeviceIDs", &api.getDeviceIDs},
		{"clGetDeviceInfo", &api.getDeviceInfo},
		{"clCreateContext", &api.createContext},
		{"clCreateProgramWithSource", &api.createProgramWithSource},
		{"clBuildProgram", &api.buildProgram},
		{"clGetProgramBuildInfo", &api.getProgramBuildInfo},
		{"clCreateKernel", &api.createKernel},
		{"clCreateBuffer", &api.createBuffer},
		{"clEnqueueWriteBuffer", &api.enqueueWriteBuffer},
		{"clEnqueueReadBuffer", &api.enqueueReadBuffer},
		{"clSetKernelArg", &api.setKernelArg},
		{"clEnqueueNDRangeKernel", &api.enqueueNDRange},
		{"clWaitForEvents", &api.waitForEvents},
		{"clReleaseEvent", &api.releaseEvent},
		{"clGetKernelWorkGroupInfo", &api.getKernelWorkGroupInfo},
		{"clReleaseMemObject", &api.releaseMem},
		{"clReleaseKernel", &api.releaseKernel},
		{"clReleaseProgram", &api.releaseProgram},
		{"clReleaseCommandQueue", &api.releaseQueue},
		{"clReleaseContext", &api.releaseContext},
	}
	for _, sym := range required {
		if err := bind(handle, sym.name, sym.fn); err != nil {
			return nil, err
		}
	}
	if err := bind(handle, "clCreateCommandQueue", &api.createQueue); err != nil {
		api.createQueue = nil
	}
	if err := bind(handle, "clCreateCommandQueueWithProperties", &api.createQueueWithProps); err != nil {
		api.createQueueWithProps = nil
	}
	api.hasQueueWithProps = api.createQueueWithProps != nil
	if api.createQueue == nil && !api.hasQueueWithProps {
		return nil, fmt.Errorf("OpenCL has neither clCreateCommandQueue nor clCreateCommandQueueWithProperties")
	}
	if bind(handle, "clGetProgramInfo", &api.getProgramInfo) == nil &&
		bind(handle, "clCreateProgramWithBinary", &api.createProgramWithBinary) == nil {
		api.hasBinary = true
	}
	return api, nil
}

func bind(handle uintptr, name string, fn any) error {
	sym, err := lookupSymbol(handle, name)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	purego.RegisterFunc(fn, sym)
	return nil
}

func clStatus(fn string, st int32) error {
	if st == clSuccess {
		return nil
	}
	return fmt.Errorf("%s failed (%d)", fn, st)
}

func (a *clAPI) platformIDs() ([]uintptr, error) {
	var n uint32
	st := a.getPlatformIDs(0, nil, &n)
	if st == clDeviceNotFound || st == clPlatformNotFoundKHR || n == 0 {
		return nil, nil
	}
	if st != clSuccess {
		return nil, clStatus("clGetPlatformIDs", st)
	}
	ids := make([]uintptr, n)
	st = a.getPlatformIDs(n, &ids[0], nil)
	if st != clSuccess {
		return nil, clStatus("clGetPlatformIDs", st)
	}
	return ids, nil
}

func (a *clAPI) deviceIDs(platform uintptr) ([]uintptr, error) {
	var n uint32
	st := a.getDeviceIDs(platform, clDeviceTypeGPU, 0, nil, &n)
	if st == clDeviceNotFound || n == 0 {
		return nil, nil
	}
	if st != clSuccess {
		return nil, clStatus("clGetDeviceIDs", st)
	}
	ids := make([]uintptr, n)
	st = a.getDeviceIDs(platform, clDeviceTypeGPU, n, &ids[0], nil)
	if st != clSuccess {
		return nil, clStatus("clGetDeviceIDs", st)
	}
	return ids, nil
}

func (a *clAPI) infoBytes(get func(uintptr, uint32, uintptr, unsafe.Pointer, *uintptr) int32, obj uintptr, param uint32) ([]byte, error) {
	var sz uintptr
	st := get(obj, param, 0, nil, &sz)
	if st != clSuccess {
		return nil, clStatus("clGet*Info", st)
	}
	if sz == 0 {
		return nil, nil
	}
	buf := make([]byte, sz)
	st = get(obj, param, sz, unsafe.Pointer(&buf[0]), nil)
	if st != clSuccess {
		return nil, clStatus("clGet*Info", st)
	}
	return buf, nil
}

func (a *clAPI) deviceScalar(dev uintptr, param uint32) (uint64, error) {
	buf, err := a.infoBytes(a.getDeviceInfo, dev, param)
	if err != nil {
		return 0, err
	}
	switch len(buf) {
	case 1:
		return uint64(buf[0]), nil
	case 4:
		return uint64(binary.LittleEndian.Uint32(buf)), nil
	case 8:
		return binary.LittleEndian.Uint64(buf), nil
	default:
		return 0, fmt.Errorf("OpenCL info param 0x%x has size %d", param, len(buf))
	}
}

func (a *clAPI) deviceString(dev uintptr, param uint32) (string, error) {
	buf, err := a.infoBytes(a.getDeviceInfo, dev, param)
	if err != nil {
		return "", err
	}
	return cString(buf), nil
}

func (a *clAPI) gpus() ([]clDeviceInfo, error) {
	platforms, err := a.platformIDs()
	if err != nil {
		return nil, err
	}
	var out []clDeviceInfo
	for _, platform := range platforms {
		ids, err := a.deviceIDs(platform)
		if err != nil {
			return nil, err
		}
		for _, id := range ids {
			info, ok, err := a.describeGPU(id)
			if err != nil {
				return nil, err
			}
			if ok {
				out = append(out, info)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return preferDevice(out[i], out[j])
	})
	return out, nil
}

func (a *clAPI) describeGPU(id uintptr) (clDeviceInfo, bool, error) {
	avail, err := a.deviceScalar(id, clDeviceAvailable)
	if err != nil {
		return clDeviceInfo{}, false, err
	}
	if avail == 0 {
		return clDeviceInfo{}, false, nil
	}
	le, err := a.deviceScalar(id, clDeviceEndianLittle)
	if err != nil {
		return clDeviceInfo{}, false, err
	}
	if le == 0 {
		return clDeviceInfo{}, false, nil
	}
	name, err := a.deviceString(id, clDeviceName)
	if err != nil {
		return clDeviceInfo{}, false, err
	}
	vendor, err := a.deviceString(id, clDeviceVendor)
	if err != nil {
		return clDeviceInfo{}, false, err
	}
	wg, err := a.deviceScalar(id, clDeviceMaxWorkGroup)
	if err != nil {
		return clDeviceInfo{}, false, err
	}
	alloc, err := a.deviceScalar(id, clDeviceMaxMemAlloc)
	if err != nil {
		return clDeviceInfo{}, false, err
	}
	globalMem, err := a.deviceScalar(id, clDeviceGlobalMem)
	if err != nil {
		return clDeviceInfo{}, false, err
	}
	units, err := a.deviceScalar(id, clDeviceMaxCompute)
	if err != nil {
		return clDeviceInfo{}, false, err
	}
	unified, err := a.deviceScalar(id, clDeviceUnifiedMem)
	if err != nil {
		unified = 1
	}
	version, _ := a.deviceString(id, clDeviceVersion)
	driver, _ := a.deviceString(id, clDriverVersion)
	return clDeviceInfo{
		id:           id,
		name:         name,
		vendor:       vendor,
		version:      version,
		driver:       driver,
		maxWorkGroup: uintptr(wg),
		maxAlloc:     alloc,
		globalMem:    globalMem,
		computeUnits: int(units),
		unified:      unified != 0 && !nvidiaDiscrete(vendor, name),
	}, true, nil
}

func nvidiaDiscrete(vendor, name string) bool {
	v := strings.ToLower(vendor + " " + name)
	return strings.Contains(v, "nvidia")
}
