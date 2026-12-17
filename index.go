//go:build amd64

package main

import (
	"encoding/hex"
	"fmt"
	"os"
	"strings"
)

func parseIndex(path string) ([16]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return [16]byte{}, err
	}
	text := strings.TrimSpace(string(data))
	text = strings.TrimPrefix(text, "0x")
	text = strings.TrimPrefix(text, "0X")
	if len(text) == 8 && isHex(text) {
		return [16]byte{}, fmt.Errorf("index file must contain a full MD5, not an 8-digit prefix")
	}
	if len(text) == 32 && isHex(text) && !rawHasInteriorNUL(data) {
		raw, err := hex.DecodeString(text)
		if err != nil {
			return [16]byte{}, err
		}
		var out [16]byte
		copy(out[:], raw)
		return out, nil
	}
	if len(data) == 16 {
		var out [16]byte
		copy(out[:], data)
		return out, nil
	}
	return [16]byte{}, fmt.Errorf("index file must be 32 hex digits or 16 raw bytes")
}

func isHex(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
		case c >= 'a' && c <= 'f':
		case c >= 'A' && c <= 'F':
		default:
			return false
		}
	}
	return true
}

func rawHasInteriorNUL(data []byte) bool {
	trimmed := strings.TrimRight(string(data), " \t\r\n")
	return strings.ContainsRune(trimmed, 0)
}
