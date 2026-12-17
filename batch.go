//go:build amd64

package main

import (
	"bufio"
	"fmt"
	"io"
	"strings"
)

const maxLineBytes = 16 << 20

type batch struct {
	strs    []string
	text    []byte
	offsets []uint32
	lengths []uint32
}

func (b batch) add(s string) {
	b.strs = append(b.strs, s)
	b.offsets = append(b.offsets, uint32(len(b.text)))
	b.lengths = append(b.lengths, uint32(len(s)))
	b.text = append(b.text, s...)
}

type lineReader struct {
	sc        *bufio.Scanner
	skipEmpty bool
	pushed    string
	hasPushed bool
	slice     []string
	sliceAt   int
}

func newLineReader(r io.Reader, skipEmpty bool) *lineReader {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), maxLineBytes)
	return &lineReader{sc: sc, skipEmpty: skipEmpty}
}

func cleanLine(s string) string {
	return strings.TrimRight(s, "\r")
}

func (r *lineReader) next() (string, bool, error) {
	if r.hasPushed {
		s := r.pushed
		r.pushed = ""
		r.hasPushed = false
		return s, true, nil
	}
	if r.sc == nil {
		if r.sliceAt >= len(r.slice) {
			return "", false, nil
		}
		s := r.slice[r.sliceAt]
		r.sliceAt++
		return s, true, nil
	}
	for r.sc.Scan() {
		s := cleanLine(r.sc.Text())
		if r.skipEmpty && s == "" {
			continue
		}
		return s, true, nil
	}
	if err := r.sc.Err(); err != nil {
		if err == bufio.ErrTooLong {
			return "", false, fmt.Errorf("line exceeds %d bytes", maxLineBytes)
		}
		return "", false, err
	}
	return "", false, nil
}

func (r *lineReader) unread(s string) {
	r.pushed = s
	r.hasPushed = true
}

func readBatch(r *lineReader, maxStrs, maxBytes int) (batch, error) {
	if maxStrs < 1 || maxBytes < 1 {
		return batch{}, fmt.Errorf("invalid batch limit")
	}
	var b batch
	for len(b.strs) < maxStrs {
		s, ok, err := r.next()
		if err != nil {
			return batch{}, err
		}
		if !ok {
			break
		}
		if len(s) > maxBytes {
			return batch{}, fmt.Errorf("string of %d bytes exceeds batch limit %d", len(s), maxBytes)
		}
		if len(b.strs) > 0 && len(b.text)+len(s) > maxBytes {
			r.unread(s)
			break
		}
		b.strs = append(b.strs, s)
		b.offsets = append(b.offsets, uint32(len(b.text)))
		b.lengths = append(b.lengths, uint32(len(s)))
		b.text = append(b.text, s...)
	}
	return b, nil
}

func countLines(r io.Reader, skipEmpty bool) (uint64, error) {
	lr := newLineReader(r, skipEmpty)
	var n uint64
	for {
		_, ok, err := lr.next()
		if err != nil {
			return 0, err
		}
		if !ok {
			return n, nil
		}
		n++
	}
}
