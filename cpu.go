//go:build amd64

package main

import (
	"crypto/md5"
	"math"
	"math/bits"
	"sync"
	"sync/atomic"
)

func confirm(s string, ref [16]byte) bool {
	return confirmBytes([]byte(s), ref)
}

func confirmBytes(b []byte, ref [16]byte) bool {
	return md5.Sum(b) == ref
}

func searchCPU(next func() (batch, error), ref [16]byte, jobs int, prog *progress) (string, bool, error) {
	if jobs < 1 {
		jobs = 1
	}
	for {
		b, err := next()
		if err != nil {
			return "", false, err
		}
		if len(b.lengths) == 0 {
			return "", false, nil
		}
		match, ok := searchBytes(b.text, b.offsets, b.lengths, ref, jobs, prog)
		if ok {
			return match, true, nil
		}
	}
}

func searchBytes(data []byte, offs, lens []int, ref [16]byte, jobs int, prog *progress) (string, bool) {
	n := len(offs)
	if n == 0 {
		return "", false
	}
	if jobs > n {
		jobs = n
	}
	if jobs < 1 {
		jobs = 1
	}
	var earliest atomic.Int64
	earliest.Store(int64(n))
	var wg sync.WaitGroup
	chunk := (n + jobs - 1) / jobs
	for w := 0; w < jobs; w++ {
		start := w * chunk
		if start >= n {
			break
		}
		end := start + chunk
		if end > n {
			end = n
		}
		wg.Add(1)
		go func(start, end int) {
			defer wg.Done()
			scanRange(data, offs, lens, start, end, ref, &earliest, prog)
		}(start, end)
	}
	wg.Wait()
	i := int(earliest.Load())
	if i < 0 || i >= n {
		return "", false
	}
	line := lineAt(data, offs[i], lens[i])
	if !confirmBytes(line, ref) {
		return "", false
	}
	return string(line), true
}

func scanRange(data []byte, offs, lens []int, start, end int, ref [16]byte, earliest *atomic.Int64, prog *progress) {
	i := start
	for i+8 <= end {
		if int64(i) >= earliest.Load() {
			return
		}
		if wideLanes() == 16 && i+16 <= end && lanesFit(lens[i:i+16]) {
			var o, l [16]int
			copy(o[:], offs[i:i+16])
			copy(l[:], lens[i:i+16])
			mask := md5x16Match(data, &o, &l, ref)
			if prog != nil {
				prog.add(16)
			}
			if hit := firstConfirmed16(data, offs, lens, i, mask, ref); hit >= 0 {
				noteHit(earliest, hit)
				return
			}
			i += 16
			continue
		}
		if lanesFit(lens[i : i+8]) {
			var o, l [8]int
			copy(o[:], offs[i:i+8])
			copy(l[:], lens[i:i+8])
			mask := md5x8Match(data, &o, &l, ref)
			if prog != nil {
				prog.add(8)
			}
			if hit := firstConfirmed(data, offs, lens, i, mask, ref); hit >= 0 {
				noteHit(earliest, hit)
				return
			}
			i += 8
			continue
		}
		step := 8
		if wideLanes() == 16 && i+16 <= end {
			step = 16
		}
		if scanScalar(data, offs, lens, i, i+step, ref, earliest, prog) {
			return
		}
		i += step
	}
	if i < end {
		scanScalar(data, offs, lens, i, end, ref, earliest, prog)
	}
}

func lanesFit(lens []int) bool {
	for _, n := range lens {
		if n > md5x8MaxLen {
			return false
		}
	}
	return true
}

func firstConfirmed16(data []byte, offs, lens []int, base int, mask uint16, ref [16]byte) int {
	for mask != 0 {
		bit := bits.TrailingZeros16(mask)
		mask &^= 1 << uint(bit)
		idx := base + bit
		if confirmBytes(lineAt(data, offs[idx], lens[idx]), ref) {
			return idx
		}
	}
	return -1
}

func firstConfirmed(data []byte, offs, lens []int, base int, mask uint8, ref [16]byte) int {
	for mask != 0 {
		bit := bits.TrailingZeros8(mask)
		mask &^= 1 << uint(bit)
		idx := base + bit
		if confirmBytes(lineAt(data, offs[idx], lens[idx]), ref) {
			return idx
		}
	}
	return -1
}

func scanScalar(data []byte, offs, lens []int, start, end int, ref [16]byte, earliest *atomic.Int64, prog *progress) bool {
	for i := start; i < end; i++ {
		if int64(i) >= earliest.Load() {
			return true
		}
		if confirmBytes(lineAt(data, offs[i], lens[i]), ref) {
			if prog != nil {
				prog.add(1)
			}
			noteHit(earliest, i)
			return true
		}
		if prog != nil {
			prog.add(1)
		}
	}
	return false
}

type fileHit struct {
	limit atomic.Int64
	mu    sync.Mutex
	off   int
	ln    int
}

func newFileHit() *fileHit {
	h := &fileHit{off: -1}
	h.limit.Store(math.MaxInt64)
	return h
}

func (h *fileHit) note(off, ln int) {
	h.mu.Lock()
	if h.off < 0 || off < h.off {
		h.off = off
		h.ln = ln
		h.limit.Store(int64(off))
	}
	h.mu.Unlock()
}

func searchMapped(data []byte, ranges [][2]int, skipEmpty bool, ref [16]byte, prog *progress) (string, bool) {
	if len(data) == 0 || len(ranges) == 0 {
		return "", false
	}
	hit := newFileHit()
	var wg sync.WaitGroup
	for _, r := range ranges {
		wg.Add(1)
		go func(start, end int) {
			defer wg.Done()
			hashMappedRange(data, start, end, skipEmpty, ref, hit, prog)
		}(r[0], r[1])
	}
	wg.Wait()
	hit.mu.Lock()
	off, ln := hit.off, hit.ln
	hit.mu.Unlock()
	if off < 0 {
		return "", false
	}
	line := data[off : off+ln]
	if !confirmBytes(line, ref) {
		return "", false
	}
	return string(line), true
}

func hashMappedRange(data []byte, start, end int, skipEmpty bool, ref [16]byte, hit *fileHit, prog *progress) {
	lanes := wideLanes()
	off := make([]int, lanes)
	ln := make([]int, lanes)
	n := 0
	flush := func() bool {
		if n == 0 {
			return false
		}
		if n == 16 && lanesFit(ln[:16]) {
			var o, l [16]int
			copy(o[:], off[:16])
			copy(l[:], ln[:16])
			mask := md5x16Match(data, &o, &l, ref)
			if prog != nil {
				prog.add(16)
			}
			for mask != 0 {
				bit := bits.TrailingZeros16(mask)
				mask &^= 1 << uint(bit)
				if confirmBytes(data[off[bit]:off[bit]+ln[bit]], ref) {
					hit.note(off[bit], ln[bit])
					n = 0
					return true
				}
			}
			n = 0
			return false
		}
		if n == 8 && lanesFit(ln[:8]) {
			var o, l [8]int
			copy(o[:], off[:8])
			copy(l[:], ln[:8])
			mask := md5x8Match(data, &o, &l, ref)
			if prog != nil {
				prog.add(8)
			}
			for mask != 0 {
				bit := bits.TrailingZeros8(mask)
				mask &^= 1 << uint(bit)
				if confirmBytes(data[off[bit]:off[bit]+ln[bit]], ref) {
					hit.note(off[bit], ln[bit])
					n = 0
					return true
				}
			}
			n = 0
			return false
		}
		for i := 0; i < n; i++ {
			if prog != nil {
				prog.add(1)
			}
			if confirmBytes(data[off[i]:off[i]+ln[i]], ref) {
				hit.note(off[i], ln[i])
				n = 0
				return true
			}
		}
		n = 0
		return false
	}
	pos := start
	for pos < end {
		if int64(pos) >= hit.limit.Load() {
			return
		}
		lineOff, lineLen, next, ok := nextLine(data, pos, end, skipEmpty)
		if !ok {
			break
		}
		off[n] = lineOff
		ln[n] = lineLen
		n++
		pos = next
		if n == lanes && flush() {
			return
		}
	}
	flush()
}

func noteHit(earliest *atomic.Int64, idx int) {
	for {
		cur := earliest.Load()
		if int64(idx) >= cur {
			return
		}
		if earliest.CompareAndSwap(cur, int64(idx)) {
			return
		}
	}
}
