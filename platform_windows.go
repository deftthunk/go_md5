//go:build amd64 && windows

package main

import (
	"bytes"
	"fmt"

	"golang.org/x/sys/windows"
)

func checkOS() error {
	major, _, build := windows.RtlGetNtVersionNumbers()
	if major < 10 || build < 22000 {
		return fmt.Errorf("requires Windows 11 (build >= 22000), got %d build %d", major, build)
	}
	return nil
}

func cString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		return string(b[:i])
	}
	return string(b)
}
