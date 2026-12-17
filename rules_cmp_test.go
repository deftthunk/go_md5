//go:build amd64

package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	hashcatBin  = "/home/vagrant/projects/external/hashcat/hashcat"
	hashcatRule = "/home/vagrant/projects/external/hashcat/rules"
	rockyouPath = "/home/vagrant/store/wordlists/rockyou_2025_00.txt"
)

func TestCompareHashcatWordlist(t *testing.T) {
	if os.Getenv("RULE_CMP") == "" {
		t.Skip("set RULE_CMP=1 to compare rule output with hashcat")
	}
	if _, err := os.Stat(hashcatBin); err != nil {
		t.Skip(err)
	}
	if _, err := os.Stat(rockyouPath); err != nil {
		t.Skip(err)
	}
	rules := hashcatRuleFiles(t)
	words := sampleRockyou(t, rockyouPath)
	fmt.Fprintf(os.Stderr, "comparing %d rule files against %d words from rockyou\n", len(rules), len(words))
	dir := t.TempDir()
	wordFile := filepath.Join(dir, "word.txt")
	for _, rf := range rules {
		loaded, err := loadRules(rf)
		if err != nil {
			t.Fatalf("%s: %v", rf, err)
		}
		fmt.Fprintf(os.Stderr, "start %s (%d rules)\n", filepath.Base(rf), len(loaded))
		for i, word := range words {
			if err := os.WriteFile(wordFile, append(append([]byte{}, word...), '\n'), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := compareOneWord(loaded, rf, wordFile, word); err != nil {
				t.Fatalf("%s word %d %q: %v", filepath.Base(rf), i, truncBytes(word), err)
			}
		}
		fmt.Fprintf(os.Stderr, "match %s %d words\n", filepath.Base(rf), len(words))
	}
}

func sampleRockyou(t *testing.T, path string) [][]byte {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	var out [][]byte
	seen := 0
	longs, weird := 0, 0
	for sc.Scan() {
		line := append([]byte{}, sc.Bytes()...)
		take := seen < 25 || seen%100000 == 0
		if !take && longs < 8 && len(line) > 40 {
			take = true
			longs++
		}
		if !take && weird < 20 && stressWord(line) {
			take = true
			weird++
		}
		if take {
			out = append(out, line)
		}
		seen++
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if len(out) == 0 {
		t.Fatal("no sample words")
	}
	return out
}

func compareOneWord(rules []rule, rulesPath, wordFile string, word []byte) error {
	session := fmt.Sprintf("cmp%d", os.Getpid())
	cmd := exec.Command(hashcatBin, "--stdout", "--quiet", "--session", session, "-a", "0", "-r", rulesPath, wordFile)
	cmd.Dir = filepath.Dir(hashcatBin)
	out, err := cmd.Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return fmt.Errorf("hashcat: %w: %s", err, ee.Stderr)
		}
		return err
	}
	lines := bytes.Split(bytes.TrimSuffix(out, []byte{'\n'}), []byte{'\n'})
	if len(out) == 0 {
		lines = nil
	}
	ei := 0
	for _, rule := range rules {
		if !hashcatStdoutRule(rule) {
			continue
		}
		b, ok := applyRule(word, rule)
		if !ok {
			continue
		}
		if ei >= len(lines) {
			return fmt.Errorf("hashcat ended at rule %q, we produced %q", truncRule(rule.raw), truncBytes(b))
		}
		want := decodeHCLine(lines[ei])
		if !bytes.Equal(b, want) {
			return fmt.Errorf("rule %q\n got %q\nwant %q", truncRule(rule.raw), truncBytes(b), truncBytes(want))
		}
		ei++
	}
	if ei != len(lines) {
		return fmt.Errorf("count got %d hashcat %d", ei, len(lines))
	}
	return nil
}

// hashcatStdoutRule reports whether hashcat --stdout will run the rule.
// Reject operations and the unimplemented recursive toggle are not converted
// into kernel rules, so --stdout drops the whole rule and prints nothing.
func hashcatStdoutRule(r rule) bool {
	for _, op := range r.ops {
		switch op.code {
		case '<', '>', '_', '!', '/', '(', ')', '=', '%', 'a':
			return false
		}
	}
	return true
}

func decodeHCLine(line []byte) []byte {
	if bytes.HasPrefix(line, []byte("$HEX[")) && len(line) >= 6 && line[len(line)-1] == ']' {
		h := line[5 : len(line)-1]
		if len(h)%2 == 0 && cmpIsHex(h) {
			out := make([]byte, len(h)/2)
			if _, err := hex.Decode(out, h); err == nil {
				return out
			}
		}
	}
	return line
}

func hashcatRuleFiles(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(hashcatRule)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".rule") {
			continue
		}
		out = append(out, filepath.Join(hashcatRule, e.Name()))
	}
	if len(out) == 0 {
		t.Fatal("no rule files")
	}
	return out
}

func writeStressWords(t *testing.T, src, dst string) int {
	t.Helper()
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	n := 0
	seen := 0
	for sc.Scan() {
		line := sc.Bytes()
		keep := seen < 500 || seen%2000 == 0 || stressWord(line)
		seen++
		if !keep {
			continue
		}
		if _, err := out.Write(line); err != nil {
			t.Fatal(err)
		}
		if _, err := out.Write([]byte{'\n'}); err != nil {
			t.Fatal(err)
		}
		n++
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	// The scanner drops a trailing empty line that has no final token if the
	// file ends in a newline. Hashcat still sees that empty line only when it
	// is a real blank line between words, which Scan does return. Nothing to add.
	return n
}

func stressWord(line []byte) bool {
	if len(line) == 0 || len(line) > 40 {
		return true
	}
	if unicode.IsSpace(rune(line[len(line)-1])) {
		return true
	}
	for _, b := range line {
		if b < 0x20 || b >= 0x7f {
			return true
		}
	}
	return false
}

func cmpCountLines(t *testing.T, path string) int {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	n := 0
	br := bufio.NewReaderSize(f, 1<<20)
	for {
		_, err := br.ReadSlice('\n')
		if err == io.EOF {
			break
		}
		if err != nil && err != bufio.ErrBufferFull {
			t.Fatal(err)
		}
		if err == nil {
			n++
		}
	}
	return n
}

func countRules(path string) (int, error) {
	rules, err := loadRules(path)
	if err != nil {
		return 0, err
	}
	return len(rules), nil
}

func compareRuleFile(t *testing.T, rulesPath, wordsPath string) {
	t.Helper()
	rules, err := loadRules(rulesPath)
	if err != nil {
		t.Fatalf("load rules: %v", err)
	}
	chunkWords := 30_000_000 / len(rules)
	if chunkWords < 100 {
		chunkWords = 100
	}
	if chunkWords > 200_000 {
		chunkWords = 200_000
	}
	in, err := os.Open(wordsPath)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	dir := t.TempDir()
	chunkPath := filepath.Join(dir, "chunk.txt")
	totalWords := 0
	totalCands := 0
	chunk := 0
	fmt.Fprintf(os.Stderr, "start %s (%d rules, %d words/chunk) vs %s\n", filepath.Base(rulesPath), len(rules), chunkWords, filepath.Base(wordsPath))
	for {
		n, err := writeChunk(sc, chunkPath, chunkWords)
		if err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			break
		}
		chunk++
		words, cands, err := compareChunk(rules, rulesPath, chunkPath, chunk)
		totalWords += words
		totalCands += cands
		if err != nil {
			t.Fatalf("chunk %d: %v", chunk, err)
		}
		fmt.Fprintf(os.Stderr, "ok %s chunk %d words %d candidates %d\n", filepath.Base(rulesPath), chunk, totalWords, totalCands)
	}
	if totalWords == 0 {
		t.Fatal("no words")
	}
	t.Logf("%d words, %d candidates match", totalWords, totalCands)
}

func writeChunk(sc *bufio.Scanner, path string, n int) (int, error) {
	f, err := os.Create(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	wrote := 0
	for wrote < n && sc.Scan() {
		if _, err := f.Write(sc.Bytes()); err != nil {
			return wrote, err
		}
		if _, err := f.Write([]byte{'\n'}); err != nil {
			return wrote, err
		}
		wrote++
	}
	if err := sc.Err(); err != nil {
		return wrote, err
	}
	return wrote, nil
}

func compareChunk(rules []rule, rulesPath, wordsPath string, chunk int) (int, int, error) {
	oursPath := wordsPath + ".ours"
	hcPath := wordsPath + ".hc"
	words, cands, err := writeOurCandidates(rules, wordsPath, oursPath)
	if err != nil {
		return words, cands, err
	}
	session := fmt.Sprintf("cmp%d", os.Getpid())
	cmd := exec.Command(hashcatBin, "--stdout", "--quiet", "--session", session, "-a", "0", "-r", rulesPath, wordsPath)
	cmd.Dir = filepath.Dir(hashcatBin)
	out, err := os.Create(hcPath)
	if err != nil {
		return words, cands, err
	}
	cmd.Stdout = out
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	runErr := cmd.Run()
	out.Close()
	if runErr != nil {
		return words, cands, fmt.Errorf("hashcat: %w\n%s", runErr, stderr.String())
	}
	if err := compareCandidateFiles(oursPath, hcPath); err != nil {
		return words, cands, err
	}
	os.Remove(oursPath)
	os.Remove(hcPath)
	return words, cands, nil
}

func writeOurCandidates(rules []rule, wordsPath, outPath string) (int, int, error) {
	in, err := os.Open(wordsPath)
	if err != nil {
		return 0, 0, err
	}
	defer in.Close()
	out, err := os.Create(outPath)
	if err != nil {
		return 0, 0, err
	}
	defer out.Close()
	bw := bufio.NewWriterSize(out, 1<<20)
	words := bufio.NewReaderSize(in, 1<<20)
	var wordBuf []byte
	var mine [rpPasswordSize]byte
	wordN := 0
	cands := 0
	for {
		word, err := readWord(words, &wordBuf)
		if err == io.EOF {
			break
		}
		if err != nil {
			return wordN, cands, err
		}
		wordN++
		for _, rule := range rules {
			n, ok := applyRuleInto(mine[:], word, rule)
			if !ok {
				continue
			}
			if _, err := bw.Write(mine[:n]); err != nil {
				return wordN, cands, err
			}
			if err := bw.WriteByte('\n'); err != nil {
				return wordN, cands, err
			}
			cands++
		}
	}
	if err := bw.Flush(); err != nil {
		return wordN, cands, err
	}
	return wordN, cands, nil
}

func compareCandidateFiles(oursPath, hcPath string) error {
	ours, err := os.Open(oursPath)
	if err != nil {
		return err
	}
	defer ours.Close()
	hc, err := os.Open(hcPath)
	if err != nil {
		return err
	}
	defer hc.Close()
	brOurs := bufio.NewReaderSize(ours, 1<<20)
	brHC := bufio.NewReaderSize(hc, 1<<20)
	var raw, dec []byte
	n := 0
	for {
		got, err1 := readPlainLine(brOurs)
		want, err2 := readHashcatCand(brHC, &raw, &dec)
		if err1 == io.EOF && err2 == io.EOF {
			return nil
		}
		if err1 == io.EOF {
			return fmt.Errorf("our output ended at candidate %d, hashcat still has %q", n, truncBytes(want))
		}
		if err1 != nil {
			return err1
		}
		if err2 == io.EOF {
			return fmt.Errorf("hashcat ended at candidate %d, we still have %q", n, truncBytes(got))
		}
		if err2 != nil {
			return err2
		}
		n++
		if !bytes.Equal(got, want) {
			return fmt.Errorf("candidate %d\n got %q\nwant %q", n, truncBytes(got), truncBytes(want))
		}
	}
}

func readPlainLine(r *bufio.Reader) ([]byte, error) {
	line, err := r.ReadSlice('\n')
	if err != nil && len(line) == 0 {
		return nil, err
	}
	if len(line) > 0 && line[len(line)-1] == '\n' {
		line = line[:len(line)-1]
	}
	if len(line) > 0 && line[len(line)-1] == '\r' {
		line = line[:len(line)-1]
	}
	out := make([]byte, len(line))
	copy(out, line)
	return out, nil
}

func compareStreams(rules []rule, wordsPath string, hashcat io.Reader) (int, int, error) {
	wf, err := os.Open(wordsPath)
	if err != nil {
		return 0, 0, err
	}
	defer wf.Close()
	words := bufio.NewReaderSize(wf, 1<<20)
	hc := bufio.NewReaderSize(hashcat, 1<<20)
	var wordBuf, hcBuf, decBuf []byte
	var mine [rpPasswordSize]byte
	wordN := 0
	cands := 0
	nextReport := time.Now().Add(2 * time.Second)
	for {
		word, err := readWord(words, &wordBuf)
		if err == io.EOF {
			break
		}
		if err != nil {
			return wordN, cands, err
		}
		wordN++
		for ri, rule := range rules {
			n, ok := applyRuleInto(mine[:], word, rule)
			if !ok {
				continue
			}
			gotHC, err := readHashcatCand(hc, &hcBuf, &decBuf)
			if err == io.EOF {
				return wordN, cands, fmt.Errorf("word %d %q rule %d %q: hashcat ended, we produced %q", wordN, truncBytes(word), ri, truncRule(rule.raw), truncBytes(mine[:n]))
			}
			if err != nil {
				return wordN, cands, err
			}
			cands++
			if cands&0x3ffff == 0 && time.Now().After(nextReport) {
				fmt.Fprintf(os.Stderr, "  %s word %d candidates %d\n", filepath.Base(wordsPath), wordN, cands)
				nextReport = time.Now().Add(2 * time.Second)
			}
			if !bytes.Equal(mine[:n], gotHC) {
				return wordN, cands, fmt.Errorf("word %d %q rule %d %q\n got %q\nwant %q", wordN, truncBytes(word), ri, truncRule(rule.raw), truncBytes(mine[:n]), truncBytes(gotHC))
			}
		}
	}
	extra, err := readHashcatCand(hc, &hcBuf, &decBuf)
	if err != io.EOF {
		if err != nil {
			return wordN, cands, err
		}
		return wordN, cands, fmt.Errorf("hashcat has extra output after %d words (%d candidates), first extra %q", wordN, cands, truncBytes(extra))
	}
	if wordN == 0 {
		return 0, 0, fmt.Errorf("no words")
	}
	return wordN, cands, nil
}

func readWord(r *bufio.Reader, buf *[]byte) ([]byte, error) {
	line, err := r.ReadSlice('\n')
	if err != nil && err != io.EOF {
		if err == bufio.ErrBufferFull {
			return nil, fmt.Errorf("word exceeds buffer")
		}
		return nil, err
	}
	if len(line) == 0 && err == io.EOF {
		return nil, io.EOF
	}
	if len(line) > 0 && line[len(line)-1] == '\n' {
		line = line[:len(line)-1]
	}
	if len(line) > 0 && line[len(line)-1] == '\r' {
		line = line[:len(line)-1]
	}
	*buf = append((*buf)[:0], line...)
	if err == io.EOF && len(line) == 0 {
		return nil, io.EOF
	}
	return *buf, nil
}

func readHashcatCand(r *bufio.Reader, raw, dec *[]byte) ([]byte, error) {
	line, err := r.ReadSlice('\n')
	if err != nil && len(line) == 0 {
		return nil, err
	}
	if len(line) > 0 && line[len(line)-1] == '\n' {
		line = line[:len(line)-1]
	}
	if len(line) > 0 && line[len(line)-1] == '\r' {
		line = line[:len(line)-1]
	}
	if bytes.HasPrefix(line, []byte("$HEX[")) && len(line) >= 6 && line[len(line)-1] == ']' {
		h := line[5 : len(line)-1]
		if len(h)%2 == 0 && cmpIsHex(h) {
			*dec = (*dec)[:0]
			*dec = append(*dec, make([]byte, len(h)/2)...)
			if _, err := hex.Decode(*dec, h); err != nil {
				return nil, err
			}
			return *dec, nil
		}
	}
	*raw = append((*raw)[:0], line...)
	return *raw, nil
}

func cmpIsHex(b []byte) bool {
	for _, c := range b {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func truncBytes(b []byte) string {
	if utf8.Valid(b) && len(b) < 80 && printable(b) {
		return string(b)
	}
	if len(b) > 40 {
		b = b[:40]
	}
	return "$HEX[" + hex.EncodeToString(b) + "]"
}

func printable(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c >= 0x7f {
			return false
		}
	}
	return true
}

func truncRule(s string) string {
	if len(s) > 80 {
		return s[:80]
	}
	return s
}
