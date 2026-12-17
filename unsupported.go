//go:build !amd64

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "go_md5: x86-64 only")
	os.Exit(2)
}
