//go:build amd64 && linux

package main

import "github.com/ebitengine/purego"

func openCLLibNames() []string {
	return []string{"libOpenCL.so.1", "libOpenCL.so"}
}

func openLibrary(path string) (uintptr, error) {
	return purego.Dlopen(path, purego.RTLD_NOW|purego.RTLD_GLOBAL)
}

func lookupSymbol(handle uintptr, name string) (uintptr, error) {
	return purego.Dlsym(handle, name)
}
