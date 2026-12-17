//go:build amd64

package main

import (
	"bytes"
	"crypto/md5"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestBest66MatchesHashcat(t *testing.T) {
	hashcat := "/home/vagrant/projects/external/hashcat/hashcat"
	rules := "/home/vagrant/projects/external/hashcat/rules/best66.rule"
	if _, err := os.Stat(hashcat); err != nil {
		t.Skip(err)
	}
	words := []string{"password", "Hello", "a", "12345"}
	got := mutateAll(t, rules, words)
	want := hashcatStdout(t, hashcat, rules, words)
	if len(got) != len(want) {
		n := len(got)
		if len(want) < n {
			n = len(want)
		}
		for i := 0; i < n; i++ {
			if got[i] != want[i] {
				t.Fatalf("count got %d want %d; first diff %d got %q want %q", len(got), len(want), i, got[i], want[i])
			}
		}
		t.Fatalf("count got %d want %d; common prefix %d extra got %q extra want %q", len(got), len(want), n, head(got[n:], 6), head(want[n:], 6))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("line %d got %q want %q", i, got[i], want[i])
		}
	}
}

func mutateAll(t *testing.T, path string, words []string) []string {
	t.Helper()
	rules, err := loadRules(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, w := range words {
		for _, r := range rules {
			b, ok := applyRule([]byte(w), r)
			if !ok {
				continue
			}
			out = append(out, string(b))
		}
	}
	return out
}

func hashcatStdout(t *testing.T, bin, rules string, words []string) []string {
	t.Helper()
	dir := t.TempDir()
	wordfile := filepath.Join(dir, "words.txt")
	var body strings.Builder
	for _, w := range words {
		body.WriteString(w)
		body.WriteByte('\n')
	}
	if err := os.WriteFile(wordfile, []byte(body.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "--stdout", "--quiet", "-a", "0", "-r", rules, wordfile)
	cmd.Dir = filepath.Dir(bin)
	out, err := cmd.Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			t.Fatalf("hashcat: %v\n%s", err, ee.Stderr)
		}
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimRight(out, "\n"), []byte("\n"))
	got := make([]string, 0, len(lines))
	for _, ln := range lines {
		if len(ln) == 0 && len(lines) == 1 {
			continue
		}
		got = append(got, string(ln))
	}
	return got
}

func head(s []string, n int) []string {
	if len(s) < n {
		return s
	}
	return s[:n]
}

func TestLoadExampleRules(t *testing.T) {
	dir := "/home/vagrant/projects/external/hashcat/rules"
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Skip(err)
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".rule") {
			continue
		}
		_, err := loadRules(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Errorf("FAIL %s: %v", e.Name(), err)
		}
	}
}

func TestRuleOpsMatchHashcat(t *testing.T) {
	hashcat := "/home/vagrant/projects/external/hashcat/hashcat"
	if _, err := os.Stat(hashcat); err != nil {
		t.Skip(err)
	}
	dir := t.TempDir()
	rules := filepath.Join(dir, "ops.rule")
	// hashcat --stdout drops rules that contain a reject, so those are
	// checked separately. $HEX[...] lines are decoded before compare.
	body := strings.Join([]string{
		":", "l", "u", "c", "C", "t", "T0", "r", "d", "f", "{", "}", "[", "]",
		"$1", "^2", "D1", "x02", "O12", "i1!", "o0Z", "'4", "sa@", "@a",
		"z2", "Z2", "q", "k", "K", "*01", "+1", "-1", ".1", ",1", "y2", "Y2",
		"E", "e-", "31-", "L1", "R1", "S", "h", "H", "p1", "v2-", "N1eo", "B1A",
		"$1$2", "c $1", "] $a", "so0", "A2\"xy\"", "Az\"!\"", "i3 ",
	}, "\n") + "\n"
	if err := os.WriteFile(rules, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	words := []string{"password", "Hello", "a", "12345", "P@ssw0rd", "seeds", "a-b-c"}
	got := mutateAll(t, rules, words)
	want := decodeHexLines(hashcatStdout(t, hashcat, rules, words))
	if len(got) != len(want) {
		n := len(got)
		if len(want) < n {
			n = len(want)
		}
		for i := 0; i < n; i++ {
			if got[i] != want[i] {
				t.Fatalf("count got %d want %d; first diff %d got %q want %q", len(got), len(want), i, got[i], want[i])
			}
		}
		t.Fatalf("count got %d want %d; extra got %q extra want %q", len(got), len(want), head(got[n:], 6), head(want[n:], 6))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("line %d got %q want %q", i, got[i], want[i])
		}
	}
}

func TestRuleStrideMatchesKernel(t *testing.T) {
	src, err := os.ReadFile("rules.cl")
	if err != nil {
		t.Fatal(err)
	}
	needle := []byte("#define RULE_STRIDE 125")
	if ruleStride != 125 || !bytes.Contains(src, needle) {
		t.Fatalf("ruleStride %d kernel drift", ruleStride)
	}
	if !bytes.Contains(src, []byte("#define POS_SAVED 255")) || posSaved != 255 {
		t.Fatal("saved-position sentinel drifted")
	}
}

func TestRejectAndSavedPos(t *testing.T) {
	cases := []struct {
		rule string
		word string
		ok   bool
		want string
	}{
		{"<4", "hello", false, ""},
		{"<8", "hello", true, "hello"},
		{">6", "hi", false, ""},
		{">4", "hello", true, "hello"},
		{"_5", "hello", true, "hello"},
		{"_4", "hello", false, ""},
		{"!e", "hello", false, ""},
		{"!x", "hello", true, "hello"},
		{"/x", "hello", false, ""},
		{"(x", "hello", false, ""},
		{"(h", "hello", true, "hello"},
		{")o", "hello", true, "hello"},
		{"=1e", "hello", true, "hello"},
		{"=1x", "hello", false, ""},
		{"%2l", "hello", true, "hello"},
		{"%3l", "hello", false, ""},
		{"%0a", "", false, ""},
		{"/a Dp", "password", true, "pssword"},
		{"/s Dp", "password", true, "pasword"},
		{"%2s Tp", "password", true, "pasSword"},
	}
	for _, tc := range cases {
		r, err := parseRule(tc.rule)
		if err != nil {
			t.Fatalf("%q: %v", tc.rule, err)
		}
		got, ok := applyRule([]byte(tc.word), r)
		if ok != tc.ok || string(got) != tc.want {
			t.Fatalf("%q on %q: got %q ok %v want %q ok %v", tc.rule, tc.word, got, ok, tc.want, tc.ok)
		}
	}
}

func TestRunRules(t *testing.T) {
	dir := t.TempDir()
	ref := md5Sum("password1")
	index := filepath.Join(dir, "index.md5")
	words := filepath.Join(dir, "words.txt")
	rules := filepath.Join(dir, "r.rule")
	if err := os.WriteFile(index, []byte(ref), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(words, []byte("nope\npassword\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rules, []byte(":\n$1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"-device", "cpu", "-r", rules, "-f", words, index}, &stdout, &stderr)
	if code != exitMatch {
		t.Fatalf("exit %d stderr %s", code, stderr.String())
	}
	if stdout.String() != "password1\n" {
		t.Fatalf("stdout %q", stdout.String())
	}
}

func TestGPURules(t *testing.T) {
	g, err := openGPU("", 0)
	if err != nil {
		t.Skip(err)
	}
	defer g.Close()
	rules, err := loadRulesBytes(":\n$1\n")
	if err != nil {
		t.Fatal(err)
	}
	ref := md5.Sum([]byte("password"))
	src := newSliceReader([]string{"nope", "password"})
	next := func() (batch, error) {
		return readBatch(src, 64, 1<<20)
	}
	match, ok, err := g.searchRules(next, rules, ref, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !ok || match != "password" {
		t.Fatalf("identity match %q ok %v", match, ok)
	}
	rules, err = loadRulesBytes("$1\n:\n")
	if err != nil {
		t.Fatal(err)
	}
	src = newSliceReader([]string{"password", "aaa"})
	next = func() (batch, error) {
		return readBatch(src, 64, 1<<20)
	}
	match, ok, err = g.searchRules(next, rules, ref, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !ok || match != "password" {
		t.Fatalf("later rule match %q ok %v", match, ok)
	}
	ref = md5.Sum([]byte("password1"))
	src = newSliceReader([]string{"nope", "password"})
	next = func() (batch, error) {
		return readBatch(src, 64, 1<<20)
	}
	match, ok, err = g.searchRules(next, rules, ref, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !ok || match != "password1" {
		t.Fatalf("mutated match %q ok %v", match, ok)
	}
	long := strings.Repeat("ab", 40)
	rules, err = loadRulesBytes("d\n")
	if err != nil {
		t.Fatal(err)
	}
	want := long + long
	ref = md5.Sum([]byte(want))
	src = newSliceReader([]string{"nope", long})
	next = func() (batch, error) {
		return readBatch(src, 64, 1<<20)
	}
	match, ok, err = g.searchRules(next, rules, ref, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !ok || match != want {
		t.Fatalf("long match len %d ok %v", len(match), ok)
	}
	rules, err = loadRulesBytes("<4\n")
	if err != nil {
		t.Fatal(err)
	}
	ref = md5.Sum([]byte("hello"))
	src = newSliceReader([]string{"hello"})
	next = func() (batch, error) {
		return readBatch(src, 64, 1<<20)
	}
	match, ok, err = g.searchRules(next, rules, ref, nil)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatalf("reject should not match, got %q", match)
	}
	rules, err = loadRulesBytes("/a Dp\n")
	if err != nil {
		t.Fatal(err)
	}
	ref = md5.Sum([]byte("pssword"))
	src = newSliceReader([]string{"password", "other"})
	next = func() (batch, error) {
		return readBatch(src, 64, 1<<20)
	}
	match, ok, err = g.searchRules(next, rules, ref, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !ok || match != "pssword" {
		t.Fatalf("saved pos match %q ok %v", match, ok)
	}
}

func TestRulesEarliestWord(t *testing.T) {
	rules, err := loadRulesBytes("$1\n:\n")
	if err != nil {
		t.Fatal(err)
	}
	words := make([]string, 64)
	for i := range words {
		words[i] = "nope"
	}
	words[0] = "secret"
	words[20] = "secret1"
	ref := md5.Sum([]byte("secret"))
	src := newSliceReader(words)
	next := func() (batch, error) {
		return readBatch(src, 32, 1<<20)
	}
	match, ok, err := searchRules(next, rules, ref, 8, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !ok || match != "secret" {
		t.Fatalf("cpu match %q ok %v", match, ok)
	}
}

func decodeHexLines(lines []string) []string {
	out := make([]string, len(lines))
	for i, ln := range lines {
		out[i] = string(decodeHexLine(ln))
	}
	return out
}

func decodeHexLine(s string) []byte {
	if strings.HasPrefix(s, "$HEX[") && strings.HasSuffix(s, "]") {
		b, err := hex.DecodeString(s[5 : len(s)-1])
		if err == nil {
			return b
		}
	}
	return []byte(s)
}

func loadRulesBytes(s string) ([]rule, error) {
	var out []rule
	for _, line := range strings.Split(s, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		r, err := parseRule(line)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

func md5Sum(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}
