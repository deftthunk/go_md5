//go:build amd64 && goexperiment.simd

package main

import (
	"encoding/binary"

	"simd/archsimd"
)

// md5x8MaxLen is the longest string that still fits in one MD5 block.
const md5x8MaxLen = 50

// md5x8Match hashes eight strings and returns a bitmask of lanes whose
// digest equals ref. Bit 0 is lane 0. Each length must be <= md5x8MaxLen.
func md5x8Match(data []byte, off, ln *[8]int, ref [16]byte) uint8 {
	var blocks [8][64]byte
	for lane := 0; lane < 8; lane++ {
		n := ln[lane]
		src := data[off[lane] : off[lane]+n]
		copy(blocks[lane][:n], src)
		blocks[lane][n] = 0x80
		binary.LittleEndian.PutUint64(blocks[lane][56:], uint64(n)*8)
	}

	var words [16][8]uint32
	for lane := 0; lane < 8; lane++ {
		b := blocks[lane][:]
		for w := 0; w < 16; w++ {
			words[w][lane] = binary.LittleEndian.Uint32(b[w*4 : w*4+4])
		}
	}
	a := archsimd.BroadcastUint32x8(0x67452301)
	b := archsimd.BroadcastUint32x8(0xefcdab89)
	c := archsimd.BroadcastUint32x8(0x98badcfe)
	d := archsimd.BroadcastUint32x8(0x10325476)
	aa, bb, cc, dd := a, b, c, d

	a = x8step(a, b, x8f(b, c, d), x8word(&words, 0), 0xd76aa478, 7)
	d = x8step(d, a, x8f(a, b, c), x8word(&words, 1), 0xe8c7b756, 12)
	c = x8step(c, d, x8f(d, a, b), x8word(&words, 2), 0x242070db, 17)
	b = x8step(b, c, x8f(c, d, a), x8word(&words, 3), 0xc1bdceee, 22)
	a = x8step(a, b, x8f(b, c, d), x8word(&words, 4), 0xf57c0faf, 7)
	d = x8step(d, a, x8f(a, b, c), x8word(&words, 5), 0x4787c62a, 12)
	c = x8step(c, d, x8f(d, a, b), x8word(&words, 6), 0xa8304613, 17)
	b = x8step(b, c, x8f(c, d, a), x8word(&words, 7), 0xfd469501, 22)
	a = x8step(a, b, x8f(b, c, d), x8word(&words, 8), 0x698098d8, 7)
	d = x8step(d, a, x8f(a, b, c), x8word(&words, 9), 0x8b44f7af, 12)
	c = x8step(c, d, x8f(d, a, b), x8word(&words, 10), 0xffff5bb1, 17)
	b = x8step(b, c, x8f(c, d, a), x8word(&words, 11), 0x895cd7be, 22)
	a = x8step(a, b, x8f(b, c, d), x8word(&words, 12), 0x6b901122, 7)
	d = x8step(d, a, x8f(a, b, c), x8word(&words, 13), 0xfd987193, 12)
	c = x8step(c, d, x8f(d, a, b), x8word(&words, 14), 0xa679438e, 17)
	b = x8step(b, c, x8f(c, d, a), x8word(&words, 15), 0x49b40821, 22)

	a = x8step(a, b, x8g(b, c, d), x8word(&words, 1), 0xf61e2562, 5)
	d = x8step(d, a, x8g(a, b, c), x8word(&words, 6), 0xc040b340, 9)
	c = x8step(c, d, x8g(d, a, b), x8word(&words, 11), 0x265e5a51, 14)
	b = x8step(b, c, x8g(c, d, a), x8word(&words, 0), 0xe9b6c7aa, 20)
	a = x8step(a, b, x8g(b, c, d), x8word(&words, 5), 0xd62f105d, 5)
	d = x8step(d, a, x8g(a, b, c), x8word(&words, 10), 0x02441453, 9)
	c = x8step(c, d, x8g(d, a, b), x8word(&words, 15), 0xd8a1e681, 14)
	b = x8step(b, c, x8g(c, d, a), x8word(&words, 4), 0xe7d3fbc8, 20)
	a = x8step(a, b, x8g(b, c, d), x8word(&words, 9), 0x21e1cde6, 5)
	d = x8step(d, a, x8g(a, b, c), x8word(&words, 14), 0xc33707d6, 9)
	c = x8step(c, d, x8g(d, a, b), x8word(&words, 3), 0xf4d50d87, 14)
	b = x8step(b, c, x8g(c, d, a), x8word(&words, 8), 0x455a14ed, 20)
	a = x8step(a, b, x8g(b, c, d), x8word(&words, 13), 0xa9e3e905, 5)
	d = x8step(d, a, x8g(a, b, c), x8word(&words, 2), 0xfcefa3f8, 9)
	c = x8step(c, d, x8g(d, a, b), x8word(&words, 7), 0x676f02d9, 14)
	b = x8step(b, c, x8g(c, d, a), x8word(&words, 12), 0x8d2a4c8a, 20)

	a = x8step(a, b, x8h(b, c, d), x8word(&words, 5), 0xfffa3942, 4)
	d = x8step(d, a, x8h(a, b, c), x8word(&words, 8), 0x8771f681, 11)
	c = x8step(c, d, x8h(d, a, b), x8word(&words, 11), 0x6d9d6122, 16)
	b = x8step(b, c, x8h(c, d, a), x8word(&words, 14), 0xfde5380c, 23)
	a = x8step(a, b, x8h(b, c, d), x8word(&words, 1), 0xa4beea44, 4)
	d = x8step(d, a, x8h(a, b, c), x8word(&words, 4), 0x4bdecfa9, 11)
	c = x8step(c, d, x8h(d, a, b), x8word(&words, 7), 0xf6bb4b60, 16)
	b = x8step(b, c, x8h(c, d, a), x8word(&words, 10), 0xbebfbc70, 23)
	a = x8step(a, b, x8h(b, c, d), x8word(&words, 13), 0x289b7ec6, 4)
	d = x8step(d, a, x8h(a, b, c), x8word(&words, 0), 0xeaa127fa, 11)
	c = x8step(c, d, x8h(d, a, b), x8word(&words, 3), 0xd4ef3085, 16)
	b = x8step(b, c, x8h(c, d, a), x8word(&words, 6), 0x04881d05, 23)
	a = x8step(a, b, x8h(b, c, d), x8word(&words, 9), 0xd9d4d039, 4)
	d = x8step(d, a, x8h(a, b, c), x8word(&words, 12), 0xe6db99e5, 11)
	c = x8step(c, d, x8h(d, a, b), x8word(&words, 15), 0x1fa27cf8, 16)
	b = x8step(b, c, x8h(c, d, a), x8word(&words, 2), 0xc4ac5665, 23)

	a = x8step(a, b, x8i(b, c, d), x8word(&words, 0), 0xf4292244, 6)
	d = x8step(d, a, x8i(a, b, c), x8word(&words, 7), 0x432aff97, 10)
	c = x8step(c, d, x8i(d, a, b), x8word(&words, 14), 0xab9423a7, 15)
	b = x8step(b, c, x8i(c, d, a), x8word(&words, 5), 0xfc93a039, 21)
	a = x8step(a, b, x8i(b, c, d), x8word(&words, 12), 0x655b59c3, 6)
	d = x8step(d, a, x8i(a, b, c), x8word(&words, 3), 0x8f0ccc92, 10)
	c = x8step(c, d, x8i(d, a, b), x8word(&words, 10), 0xffeff47d, 15)
	b = x8step(b, c, x8i(c, d, a), x8word(&words, 1), 0x85845dd1, 21)
	a = x8step(a, b, x8i(b, c, d), x8word(&words, 8), 0x6fa87e4f, 6)
	d = x8step(d, a, x8i(a, b, c), x8word(&words, 15), 0xfe2ce6e0, 10)
	c = x8step(c, d, x8i(d, a, b), x8word(&words, 6), 0xa3014314, 15)
	b = x8step(b, c, x8i(c, d, a), x8word(&words, 13), 0x4e0811a1, 21)
	a = x8step(a, b, x8i(b, c, d), x8word(&words, 4), 0xf7537e82, 6)
	d = x8step(d, a, x8i(a, b, c), x8word(&words, 11), 0xbd3af235, 10)
	c = x8step(c, d, x8i(d, a, b), x8word(&words, 2), 0x2ad7d2bb, 15)
	b = x8step(b, c, x8i(c, d, a), x8word(&words, 9), 0xeb86d391, 21)

	a = a.Add(aa)
	b = b.Add(bb)
	c = c.Add(cc)
	d = d.Add(dd)

	t0 := binary.LittleEndian.Uint32(ref[0:4])
	t1 := binary.LittleEndian.Uint32(ref[4:8])
	t2 := binary.LittleEndian.Uint32(ref[8:12])
	t3 := binary.LittleEndian.Uint32(ref[12:16])
	mask := a.Equal(archsimd.BroadcastUint32x8(t0))
	mask = mask.And(b.Equal(archsimd.BroadcastUint32x8(t1)))
	mask = mask.And(c.Equal(archsimd.BroadcastUint32x8(t2)))
	mask = mask.And(d.Equal(archsimd.BroadcastUint32x8(t3)))
	return mask.ToBits()
}

func x8word(words *[16][8]uint32, i int) archsimd.Uint32x8 {
	return archsimd.LoadUint32x8Array(&words[i])
}

func x8step(a, b, f, x archsimd.Uint32x8, t uint32, s uint64) archsimd.Uint32x8 {
	sum := a.Add(f).Add(x).Add(archsimd.BroadcastUint32x8(t))
	return b.Add(sum.RotateAllLeft(s))
}

func x8f(x, y, z archsimd.Uint32x8) archsimd.Uint32x8 {
	return x.And(y).Or(x.Not().And(z))
}

func x8g(x, y, z archsimd.Uint32x8) archsimd.Uint32x8 {
	return x.And(z).Or(y.And(z.Not()))
}

func x8h(x, y, z archsimd.Uint32x8) archsimd.Uint32x8 {
	return x.Xor(y).Xor(z)
}

func x8i(x, y, z archsimd.Uint32x8) archsimd.Uint32x8 {
	return y.Xor(x.Or(z.Not()))
}
