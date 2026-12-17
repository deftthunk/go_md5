//go:build amd64 && windows

package main

import "golang.org/x/sys/windows"

func openCLLibNames() []string {
	return []string{"OpenCL.dll"}
}

func openLibrary(path string) (uintptr, error) {
	handle, err := windows.LoadLibrary(path)
	if err != nil {
		return 0, err
	}
	return uintptr(handle), nil
}

func lookupSymbol(handle uintptr, name string) (uintptr, error) {
	return windows.GetProcAddress(windows.Handle(handle), name)
}
