//go:build amd64

package main

import (
	"bytes"
	"crypto/md5"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseIndex(t *testing.T) {
	dir := t.TempDir()
	sum := md5.Sum([]byte("hello"))
	hexPath := filepath.Join(dir, "hex.md5")
	if err := os.WriteFile(hexPath, []byte(hex.EncodeToString(sum[:])+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := parseIndex(hexPath)
	if err != nil {
		t.Fatal(err)
	}
	if got != sum {
		t.Fatalf("hex parse = %x, want %x", got, sum)
	}

	rawPath := filepath.Join(dir, "raw.md5")
	if err := os.WriteFile(rawPath, sum[:], 0o644); err != nil {
		t.Fatal(err)
	}
	got, err = parseIndex(rawPath)
	if err != nil {
		t.Fatal(err)
	}
	if got != sum {
		t.Fatalf("raw parse = %x, want %x", got, sum)
	}

	pref := filepath.Join(dir, "prefix.md5")
	if err := os.WriteFile(pref, []byte("d41d8cd9\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := parseIndex(pref); err == nil {
		t.Fatal("expected prefix file to be rejected")
	}
}

func TestCleanLineAndSkip(t *testing.T) {
	r := newLineReader(strings.NewReader("a\r\n\n b\n"), true)
	var got []string
	for {
		s, ok, err := r.next()
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			break
		}
		got = append(got, s)
	}
	want := []string{"a", " b"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got %q", got)
	}
}

func TestCPUMatchStops(t *testing.T) {
	ref := md5.Sum([]byte("hit"))
	src := newSliceReader([]string{"no", "hit", "later"})
	var sawMatch bool
	next := func() (batch, error) {
		if sawMatch {
			t.Fatal("read a batch after a match")
		}
		b, err := readBatch(src, 1, 1024)
		if err != nil {
			return batch{}, err
		}
		for _, s := range b.strs {
			if s == "hit" {
				sawMatch = true
			}
		}
		return b, nil
	}
	match, ok, err := searchCPU(next, ref, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !ok || match != "hit" {
		t.Fatalf("match=%q ok=%v", match, ok)
	}
}

func TestCPUNoMatch(t *testing.T) {
	ref := md5.Sum([]byte("missing"))
	src := newSliceReader([]string{"a", "b"})
	next := func() (batch, error) {
		return readBatch(src, 8, 1024)
	}
	_, ok, err := searchCPU(next, ref, 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("unexpected match")
	}
}

func TestRunFileMatch(t *testing.T) {
	dir := t.TempDir()
	ref := md5.Sum([]byte("hello"))
	index := filepath.Join(dir, "index.md5")
	words := filepath.Join(dir, "words.txt")
	if err := os.WriteFile(index, []byte(hex.EncodeToString(ref[:])), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(words, []byte("alpha\r\nhello\r\ngamma\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"-device", "cpu", "-f", words, index}, &stdout, &stderr)
	if code != exitMatch {
		t.Fatalf("exit %d stderr %s", code, stderr.String())
	}
	if stdout.String() != "hello\n" {
		t.Fatalf("stdout %q", stdout.String())
	}
	if !bytes.Contains(stderr.Bytes(), []byte("h/sec")) {
		t.Fatalf("stderr missing progress: %q", stderr.String())
	}
}

func TestRunNoMatch(t *testing.T) {
	dir := t.TempDir()
	ref := md5.Sum([]byte("nope"))
	index := filepath.Join(dir, "index.md5")
	if err := os.WriteFile(index, []byte(hex.EncodeToString(ref[:])+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"-device", "cpu", index, "a", "b"}, &stdout, &stderr)
	if code != exitNone {
		t.Fatalf("exit %d stderr %s", code, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout %q", stdout.String())
	}
}

func TestMD5x8MatchesStdlib(t *testing.T) {
	lanes := []string{
		"",
		"a",
		"abc",
		"hello",
		strings.Repeat("x", 15),
		strings.Repeat("y", 31),
		strings.Repeat("z", 49),
		strings.Repeat("q", 50),
	}
	var data []byte
	var off, ln [8]int
	for i, s := range lanes {
		off[i] = len(data)
		ln[i] = len(s)
		data = append(data, s...)
	}
	for i, s := range lanes {
		ref := md5.Sum([]byte(s))
		mask := md5x8Match(data, &off, &ln, ref)
		if mask&(1<<uint(i)) == 0 {
			t.Fatalf("lane %d (%q) not set, mask=%08b", i, s, mask)
		}
		if bits := mask &^ (1 << uint(i)); bits != 0 {
			t.Fatalf("lane %d unexpected extra bits %08b", i, bits)
		}
	}
	none := md5.Sum([]byte("not-in-the-group"))
	if mask := md5x8Match(data, &off, &ln, none); mask != 0 {
		t.Fatalf("unexpected mask %08b", mask)
	}
}

func benchLanes() ([]byte, [8]int, [8]int) {
	var data []byte
	var off, ln [8]int
	for i := 0; i < 8; i++ {
		s := strings.Repeat("a", 8+i)
		off[i] = len(data)
		ln[i] = len(s)
		data = append(data, s...)
	}
	return data, off, ln
}

func BenchmarkMD5x8Kernel(b *testing.B) {
	data, off, ln := benchLanes()
	ref := md5.Sum([]byte("missing"))
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = md5x8Match(data, &off, &ln, ref)
	}
}

func BenchmarkScalar8(b *testing.B) {
	data, off, ln := benchLanes()
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for lane := 0; lane < 8; lane++ {
			_ = md5.Sum(data[off[lane] : off[lane]+ln[lane]])
		}
	}
}

func BenchmarkHashShort(b *testing.B) {
	const n = 1 << 16
	lines := make([]string, n)
	var data []byte
	offs := make([]int, n)
	lens := make([]int, n)
	for i := 0; i < n; i++ {
		s := "pw" + strings.Repeat("a", i%40)
		offs[i] = len(data)
		lens[i] = len(s)
		data = append(data, s...)
		lines[i] = s
	}
	ref := md5.Sum([]byte("missing-target"))
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = searchBytes(data, offs, lens, ref, 1, nil)
	}
}

func TestSearchMapped(t *testing.T) {
	data := []byte("no\nhit\nlater\n")
	ref := md5.Sum([]byte("hit"))
	ranges := splitRanges(data, 2)
	match, ok := searchMapped(data, ranges, false, ref, nil)
	if !ok || match != "hit" {
		t.Fatalf("match=%q ok=%v ranges=%v", match, ok, ranges)
	}
}

func TestIndexLines(t *testing.T) {
	data := []byte("a\r\n\nb\n")
	offs, lens := indexLines(data, true)
	if len(offs) != 2 || string(lineAt(data, offs[0], lens[0])) != "a" || string(lineAt(data, offs[1], lens[1])) != "b" {
		t.Fatalf("offs=%v lens=%v", offs, lens)
	}
}

func TestKernelMajor(t *testing.T) {
	n, err := kernelMajor("6.8.1-foo")
	if err != nil || n != 6 {
		t.Fatalf("6.x: %d %v", n, err)
	}
	n, err = kernelMajor("7.3.6-300.fc45.x86_64")
	if err != nil || n != 7 {
		t.Fatalf("7.x: %d %v", n, err)
	}
	if _, err := kernelMajor("linux"); err == nil {
		t.Fatal("expected error")
	}
}

func TestGPUMatch(t *testing.T) {
	g, err := openGPU("", 0)
	if err != nil {
		t.Skip(err)
	}
	defer g.Close()

	samples := []string{
		"",
		"a",
		"abc",
		"hello",
		strings.Repeat("a", 55),
		strings.Repeat("b", 56),
		strings.Repeat("c", 64),
		strings.Repeat("d", 128),
		strings.Repeat("e", 1000),
	}
	for _, s := range samples {
		ref := md5.Sum([]byte(s))
		src := newSliceReader([]string{"nope", s, "tail"})
		next := func() (batch, error) {
			return readBatch(src, g.maxStrs, g.maxBytes)
		}
		match, ok, err := g.search(next, ref, nil)
		if err != nil {
			t.Fatalf("%q: %v", s, err)
		}
		if !ok || match != s {
			t.Fatalf("%q: match=%q ok=%v", s, match, ok)
		}
	}
}
