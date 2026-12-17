//go:build amd64 && !goexperiment.simd

package main

import "crypto/md5"

const md5x8MaxLen = 50

func wideLanes() int { return 8 }

func md5x8Match(data []byte, off, ln *[8]int, ref [16]byte) uint8 {
	var mask uint8
	for i := 0; i < 8; i++ {
		s := data[off[i] : off[i]+ln[i]]
		if md5.Sum(s) == ref {
			mask |= 1 << uint(i)
		}
	}
	return mask
}
