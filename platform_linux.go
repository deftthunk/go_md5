//go:build amd64 && linux

package main

import (
	"bytes"
	"fmt"

	"golang.org/x/sys/unix"
)

func checkOS() error {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return fmt.Errorf("uname: %w", err)
	}
	rel := cString(u.Release[:])
	major, err := kernelMajor(rel)
	if err != nil {
		return fmt.Errorf("kernel version %q: %w", rel, err)
	}
	if major < 6 {
		return fmt.Errorf("requires Linux kernel 6 or newer (got %s)", rel)
	}
	return nil
}

func cString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		return string(b[:i])
	}
	return string(b)
}
