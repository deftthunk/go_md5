//go:build amd64

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"
)

func programCachePath(info clDeviceInfo) (string, error) {
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	key := sha256.Sum256([]byte(info.name + "\x00" + info.version + "\x00" + info.driver))
	name := hex.EncodeToString(key[:8]) + ".bin"
	return filepath.Join(dir, "go_md5", name), nil
}

func sourceHash() string {
	sum := sha256.Sum256([]byte(kernelSource))
	return hex.EncodeToString(sum[:])
}

func (g *gpuDevice) tryLoadBinary() bool {
	if g.api == nil || !g.api.hasBinary || g.api.createProgramWithBinary == nil {
		return false
	}
	path, err := programCachePath(g.info)
	if err != nil {
		return false
	}
	blob, err := os.ReadFile(path)
	if err != nil || len(blob) < 80 {
		return false
	}
	text := string(blob)
	nl := strings.IndexByte(text, '\n')
	if nl < 0 || text[:nl] != sourceHash() {
		return false
	}
	bin := blob[nl+1:]
	dev := g.device
	length := uintptr(len(bin))
	ptr := unsafe.Pointer(&bin[0])
	var status, errcode int32
	prog := g.api.createProgramWithBinary(g.ctx, 1, &dev, &length, &ptr, &status, &errcode)
	runtime.KeepAlive(bin)
	if prog == 0 || errcode != clSuccess || status != clSuccess {
		if prog != 0 {
			g.api.releaseProgram(prog)
		}
		return false
	}
	st := g.api.buildProgram(prog, 1, &dev, "", nil, nil)
	if st != clSuccess {
		g.api.releaseProgram(prog)
		return false
	}
	if g.program != 0 {
		g.api.releaseProgram(g.program)
	}
	g.program = prog
	return true
}

func (g *gpuDevice) saveBinary() {
	if g.api == nil || !g.api.hasBinary || g.program == 0 || g.api.getProgramInfo == nil {
		return
	}
	var sz uintptr
	st := g.api.getProgramInfo(g.program, clProgramBinarySizes, unsafe.Sizeof(sz), unsafe.Pointer(&sz), nil)
	if st != clSuccess || sz == 0 {
		return
	}
	bin := make([]byte, sz)
	ptr := unsafe.Pointer(&bin[0])
	st = g.api.getProgramInfo(g.program, clProgramBinaries, unsafe.Sizeof(ptr), unsafe.Pointer(&ptr), nil)
	if st != clSuccess {
		return
	}
	path, err := programCachePath(g.info)
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return
	}
	payload := append([]byte(sourceHash()+"\n"), bin...)
	_ = os.WriteFile(path, payload, 0o644)
}
