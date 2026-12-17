//go:build amd64

package main

import (
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/sys/cpu"
)

func checkPlatform() error {
	if err := checkCPU(); err != nil {
		return err
	}
	return checkOS()
}

func checkCPU() error {
	var missing []string
	if !cpu.X86.HasAVX {
		missing = append(missing, "AVX")
	}
	if !cpu.X86.HasAVX2 {
		missing = append(missing, "AVX2")
	}
	if !cpu.X86.HasBMI1 {
		missing = append(missing, "BMI1")
	}
	if !cpu.X86.HasBMI2 {
		missing = append(missing, "BMI2")
	}
	if !cpu.X86.HasFMA {
		missing = append(missing, "FMA")
	}
	if len(missing) == 0 {
		return nil
	}
	return fmt.Errorf("requires x86-64-v3, missing %s", strings.Join(missing, ", "))
}

func kernelMajor(rel string) (int, error) {
	i := 0
	for i < len(rel) && rel[i] >= '0' && rel[i] <= '9' {
		i++
	}
	if i == 0 {
		return 0, fmt.Errorf("no major version")
	}
	return strconv.Atoi(rel[:i])
}
