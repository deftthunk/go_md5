//go:build amd64

package main

import (
	"crypto/md5"
	"sort"
	"sync"
)

func confirm(s string, ref [16]byte) bool {
	return md5.Sum([]byte(s)) == ref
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
		if len(b.strs) == 0 {
			return "", false, nil
		}
		match, ok := hashBatchCPU(b, ref, jobs, prog)
		if ok {
			return match, true, nil
		}
	}
}

func hashBatchCPU(b batch, ref [16]byte, jobs int, prog *progress) (string, bool) {
	n := len(b.strs)
	if jobs > n {
		jobs = n
	}
	if jobs < 1 {
		jobs = 1
	}
	chunk := (n + jobs - 1) / jobs
	hits := make([]int, 0, 1)
	var mu sync.Mutex
	var wg sync.WaitGroup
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
			h := md5.New()
			sum := make([]byte, 0, md5.Size)
			for i := start; i < end; i++ {
				off := b.offsets[i]
				ln := b.lengths[i]
				h.Reset()
				_, _ = h.Write(b.text[off : off+ln])
				sum = h.Sum(sum[:0])
				var dig [16]byte
				copy(dig[:], sum)
				if prog != nil {
					prog.add(1)
				}
				if dig == ref {
					mu.Lock()
					hits = append(hits, i)
					mu.Unlock()
					return
				}
			}
		}(start, end)
	}
	wg.Wait()
	return earliestConfirmed(b, hits, ref)
}

func earliestConfirmed(b batch, hits []int, ref [16]byte) (string, bool) {
	if len(hits) == 0 {
		return "", false
	}
	sort.Ints(hits)
	for _, i := range hits {
		if i < 0 || i >= len(b.strs) {
			continue
		}
		if confirm(b.strs[i], ref) {
			return b.strs[i], true
		}
	}
	return "", false
}
