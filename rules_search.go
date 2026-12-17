//go:build amd64

package main

import (
	"math/bits"
	"sync"
	"sync/atomic"
)

func searchRules(next func() (batch, error), rules []rule, ref [16]byte, jobs int, prog *progress) (string, bool, error) {
	if len(rules) == 0 {
		return "", false, errNoRules
	}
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
		match, ok := searchRulesBatch(b.text, b.offsets, b.lengths, rules, ref, jobs, prog)
		if ok {
			return match, true, nil
		}
	}
}

var errNoRules = errString("no rules")

type errString string

func (e errString) Error() string { return string(e) }

func searchRulesBatch(data []byte, offs, lens []int, rules []rule, ref [16]byte, jobs int, prog *progress) (string, bool) {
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
	var mu sync.Mutex
	bestWord := n
	var bestText string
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
			i := start
			for i < end {
				if int64(i) >= earliest.Load() {
					return
				}
				step := 8
				if i+step > end {
					step = end - i
				}
				rel, text, ok := scanRuleGroup(data, offs, lens, i, step, rules, ref, prog)
				if !ok {
					i += step
					continue
				}
				hit := i + rel
				for {
					cur := earliest.Load()
					if int64(hit) >= cur || earliest.CompareAndSwap(cur, int64(hit)) {
						break
					}
				}
				mu.Lock()
				if hit < bestWord {
					bestWord = hit
					bestText = text
				}
				mu.Unlock()
				return
			}
		}(start, end)
	}
	wg.Wait()
	if bestWord >= n {
		return "", false
	}
	return bestText, true
}

func scanRuleGroup(data []byte, offs, lens []int, base, n int, rules []rule, ref [16]byte, prog *progress) (int, string, bool) {
	var bufs [8][rpPasswordSize]byte
	var outLen [8]int
	best := n
	var bestText string
	for ri := range rules {
		limit := best
		if limit > n {
			limit = n
		}
		for w := 0; w < limit; w++ {
			outLen[w] = -1
			word := lineAt(data, offs[base+w], lens[base+w])
			if len(word) > rpPasswordSize {
				continue
			}
			m, ok := applyRuleInto(bufs[w][:], word, rules[ri])
			if !ok {
				continue
			}
			outLen[w] = m
		}
		if prog != nil {
			prog.add(uint64(n))
		}
		hit := firstCandidate(&bufs, &outLen, limit, ref)
		if hit >= 0 && hit < best {
			best = hit
			bestText = string(bufs[hit][:outLen[hit]])
			if best == 0 {
				break
			}
		}
	}
	if best >= n {
		return 0, "", false
	}
	return best, bestText, true
}

func firstCandidate(bufs *[8][rpPasswordSize]byte, lens *[8]int, n int, ref [16]byte) int {
	if n == 8 && candidatesFit(lens, 8) {
		if hit := simd8Candidates(bufs, lens, ref); hit >= 0 {
			return hit
		}
		return -1
	}
	for i := 0; i < n; i++ {
		if lens[i] < 0 {
			continue
		}
		if confirmBytes(bufs[i][:lens[i]], ref) {
			return i
		}
	}
	return -1
}

func candidatesFit(lens *[8]int, n int) bool {
	for i := 0; i < n; i++ {
		if lens[i] < 0 || lens[i] > md5x8MaxLen {
			return false
		}
	}
	return true
}

func simd8Candidates(bufs *[8][rpPasswordSize]byte, lens *[8]int, ref [16]byte) int {
	var packed [8 * 64]byte
	var o, l [8]int
	at := 0
	for i := 0; i < 8; i++ {
		o[i] = at
		l[i] = lens[i]
		copy(packed[at:at+l[i]], bufs[i][:l[i]])
		at += l[i]
	}
	mask := md5x8Match(packed[:at], &o, &l, ref)
	for mask != 0 {
		bit := bits.TrailingZeros8(mask)
		mask &^= 1 << uint(bit)
		if confirmBytes(bufs[bit][:lens[bit]], ref) {
			return bit
		}
	}
	return -1
}
