//go:build amd64

package main

import (
	"bytes"
	"fmt"
	"sync"
)

// nextLine returns the next kept line in data[i:limit).
// next is the index of the byte after the newline, or limit.
func nextLine(data []byte, i, limit int, skipEmpty bool) (off, ln, next int, ok bool) {
	for i < limit {
		rel := bytes.IndexByte(data[i:limit], '\n')
		end := limit
		next = limit
		if rel >= 0 {
			end = i + rel
			next = end + 1
		}
		lineEnd := end
		if lineEnd > i && data[lineEnd-1] == '\r' {
			lineEnd--
		}
		n := lineEnd - i
		if !(skipEmpty && n == 0) {
			return i, n, next, true
		}
		if rel < 0 {
			return 0, 0, next, false
		}
		i = next
	}
	return 0, 0, i, false
}

func indexLines(data []byte, skipEmpty bool) ([]int, []int) {
	var offs, lens []int
	i := 0
	for {
		off, ln, next, ok := nextLine(data, i, len(data), skipEmpty)
		if !ok {
			return offs, lens
		}
		offs = append(offs, off)
		lens = append(lens, ln)
		i = next
	}
}

// splitRanges divides data into jobs newline-aligned ranges.
func splitRanges(data []byte, jobs int) [][2]int {
	if jobs < 1 || len(data) == 0 {
		return [][2]int{{0, len(data)}}
	}
	ranges := make([][2]int, 0, jobs)
	start := 0
	stride := len(data) / jobs
	if stride < 1 {
		return [][2]int{{0, len(data)}}
	}
	for w := 1; w < jobs; w++ {
		pos := stride * w
		if pos <= start || pos >= len(data) {
			break
		}
		rel := bytes.IndexByte(data[pos:], '\n')
		if rel < 0 {
			break
		}
		boundary := pos + rel + 1
		if boundary <= start || boundary >= len(data) {
			continue
		}
		ranges = append(ranges, [2]int{start, boundary})
		start = boundary
	}
	ranges = append(ranges, [2]int{start, len(data)})
	return ranges
}

func countMapped(data []byte, ranges [][2]int, skipEmpty bool) uint64 {
	if len(ranges) == 0 {
		return 0
	}
	counts := make([]uint64, len(ranges))
	var wg sync.WaitGroup
	for i, r := range ranges {
		wg.Add(1)
		go func(i, start, end int) {
			defer wg.Done()
			var n uint64
			pos := start
			for {
				_, _, next, ok := nextLine(data, pos, end, skipEmpty)
				if !ok {
					break
				}
				n++
				pos = next
			}
			counts[i] = n
		}(i, r[0], r[1])
	}
	wg.Wait()
	var total uint64
	for _, n := range counts {
		total += n
	}
	return total
}

func lineAt(data []byte, off, ln int) []byte {
	return data[off : off+ln]
}

type mapCursor struct {
	data []byte
	i    int
	skip bool
}

func (c *mapCursor) nextBatch(maxStrs, maxBytes int) (batch, error) {
	if maxStrs < 1 || maxBytes < 1 {
		return batch{}, fmt.Errorf("invalid batch limit")
	}
	var b batch
	for len(b.lengths) < maxStrs && c.i < len(c.data) {
		off, ln, next, ok := nextLine(c.data, c.i, len(c.data), c.skip)
		if !ok {
			break
		}
		if ln > maxBytes {
			return batch{}, fmt.Errorf("string of %d bytes exceeds batch limit %d", ln, maxBytes)
		}
		if len(b.lengths) > 0 && len(b.text)+ln > maxBytes {
			break
		}
		b.offsets = append(b.offsets, len(b.text))
		b.lengths = append(b.lengths, ln)
		b.text = append(b.text, c.data[off:off+ln]...)
		c.i = next
	}
	return b, nil
}
