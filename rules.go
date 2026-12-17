//go:build amd64

package main

import (
	"bufio"
	"fmt"
	"os"
	"unicode/utf8"
)

const (
	rpPasswordSize = 256
	rpRulesMax     = 31
	ruleOpBytes    = 4
	ruleStride     = 1 + rpRulesMax*ruleOpBytes
	// posSaved is the packed form of hashcat's 'p' position: the index of
	// the character last accepted by '/' or '%'.
	posSaved = 255
)

type ruleOp struct {
	code byte
	p0   byte
	p1   byte
	p2   byte
}

type rule struct {
	raw string
	ops []ruleOp
}

func loadRules(path string) ([]rule, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []rule
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := sc.Text()
		trim := trimSpace(line)
		if trim == "" || trim[0] == '#' {
			continue
		}
		r, err := parseRule(line)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, lineNo, err)
		}
		out = append(out, r)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: no rules", path)
	}
	return out, nil
}

func parseRule(line string) (rule, error) {
	raw := decodeRuleEscapes(line)
	ops, err := compileRule(raw)
	if err != nil {
		return rule{}, err
	}
	return rule{raw: line, ops: ops}, nil
}

func decodeRuleEscapes(s string) []byte {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) && s[i+1] == 'x' && isHexByte(s[i+2]) && isHexByte(s[i+3]) {
			out = append(out, hexByte(s[i+2], s[i+3]))
			i += 3
			continue
		}
		out = append(out, s[i])
	}
	return out
}

func compileRule(raw []byte) ([]ruleOp, error) {
	var ops []ruleOp
	add := func(op ruleOp) error {
		if len(ops) >= rpRulesMax {
			return fmt.Errorf("rule exceeds %d operations", rpRulesMax)
		}
		ops = append(ops, op)
		return nil
	}
	for i := 0; i < len(raw); {
		if raw[i] == ' ' || raw[i] == '\t' {
			i++
			continue
		}
		if raw[i] == '#' {
			break
		}
		op := raw[i]
		switch op {
		case ':', 'l', 'u', 'c', 'C', 't', 'r', 'd', 'f', '{', '}', '[', ']', 'q', 'k', 'K', 'E', 'h', 'H', 'S', 'a':
			if err := add(ruleOp{code: op}); err != nil {
				return nil, err
			}
			i++
		case '$', '^':
			seq, n, err := takeChars(raw, i+1)
			if err != nil {
				return nil, fmt.Errorf("rule %q missing parameter", string(rune(op)))
			}
			if op == '^' {
				for j := len(seq) - 1; j >= 0; j-- {
					if err := add(ruleOp{code: op, p0: seq[j]}); err != nil {
						return nil, err
					}
				}
			} else {
				for _, b := range seq {
					if err := add(ruleOp{code: op, p0: b}); err != nil {
						return nil, err
					}
				}
			}
			i += 1 + n
		case '@', 'e', '!', '/', '(', ')':
			if i+1 >= len(raw) {
				return nil, fmt.Errorf("rule %q missing parameter", string(rune(op)))
			}
			if err := add(ruleOp{code: op, p0: raw[i+1]}); err != nil {
				return nil, err
			}
			i += 2
		case 'T', 'D', '\'', '+', '-', '.', ',', 'L', 'R', '<', '>', '_', 'z', 'Z', 'y', 'Y', 'p':
			if i+1 >= len(raw) {
				return nil, fmt.Errorf("rule %q missing parameter", string(rune(op)))
			}
			pos, err := parsePos(raw[i+1])
			if err != nil {
				return nil, err
			}
			if err := add(ruleOp{code: op, p0: pos}); err != nil {
				return nil, err
			}
			i += 2
		case 's':
			if i+2 >= len(raw) {
				return nil, fmt.Errorf("rule %q missing parameters", string(rune(op)))
			}
			if err := add(ruleOp{code: op, p0: raw[i+1], p1: raw[i+2]}); err != nil {
				return nil, err
			}
			i += 3
		case 'i', 'o', 'v':
			if i+2 >= len(raw) {
				return nil, fmt.Errorf("rule %q missing parameters", string(rune(op)))
			}
			pos, err := parsePos(raw[i+1])
			if err != nil {
				return nil, err
			}
			seq, n, err := takeChars(raw, i+2)
			if err != nil {
				return nil, err
			}
			if n > 1 && pos == posSaved {
				return nil, fmt.Errorf("multibyte character with saved position")
			}
			for j, b := range seq {
				p := pos
				if pos != posSaved {
					if int(pos)+j > 255 {
						return nil, fmt.Errorf("position out of range")
					}
					p = byte(int(pos) + j)
				}
				if err := add(ruleOp{code: op, p0: p, p1: b}); err != nil {
					return nil, err
				}
			}
			i += 2 + n
		case 'x', 'O', '*':
			if i+2 >= len(raw) {
				return nil, fmt.Errorf("rule %q missing parameters", string(rune(op)))
			}
			p0, err := parsePos(raw[i+1])
			if err != nil {
				return nil, err
			}
			p1, err := parsePos(raw[i+2])
			if err != nil {
				return nil, err
			}
			if err := add(ruleOp{code: op, p0: p0, p1: p1}); err != nil {
				return nil, err
			}
			i += 3
		case '3', '=', '%', 'B':
			if i+2 >= len(raw) {
				return nil, fmt.Errorf("rule %q missing parameters", string(rune(op)))
			}
			p0, err := parsePos(raw[i+1])
			if err != nil {
				return nil, err
			}
			if err := add(ruleOp{code: op, p0: p0, p1: raw[i+2]}); err != nil {
				return nil, err
			}
			i += 3
		case 'N':
			if i+3 >= len(raw) {
				return nil, fmt.Errorf("rule %q missing parameters", string(rune(op)))
			}
			p0, err := parsePos(raw[i+1])
			if err != nil {
				return nil, err
			}
			if err := add(ruleOp{code: op, p0: p0, p1: raw[i+2], p2: raw[i+3]}); err != nil {
				return nil, err
			}
			i += 4
		case 'A':
			expanded, n, err := expandInsertString(raw[i:])
			if err != nil {
				return nil, err
			}
			for _, e := range expanded {
				if err := add(e); err != nil {
					return nil, err
				}
			}
			i += n
		case 'M', '4', '6', 'X', 'Q':
			return nil, fmt.Errorf("memory rule %q is not supported", string(rune(op)))
		case '~':
			return nil, fmt.Errorf("class rule %q is not supported", string(rune(op)))
		default:
			return nil, fmt.Errorf("unknown rule op %q", string(rune(op)))
		}
	}
	if len(ops) == 0 {
		ops = append(ops, ruleOp{code: ':'})
	}
	return ops, nil
}

func utf8SeqLen(b []byte) int {
	if len(b) == 0 {
		return 0
	}
	r, n := utf8.DecodeRune(b)
	if r == utf8.RuneError && n == 1 {
		return 1
	}
	return n
}

func takeChars(raw []byte, i int) ([]byte, int, error) {
	if i >= len(raw) {
		return nil, 0, fmt.Errorf("missing parameter")
	}
	n := utf8SeqLen(raw[i:])
	if n < 1 {
		n = 1
	}
	return raw[i : i+n], n, nil
}

func parsePos(c byte) (byte, error) {
	if c == 'p' {
		return posSaved, nil
	}
	v, ok := posValue(c)
	if !ok {
		return 0, fmt.Errorf("bad position %q", c)
	}
	return byte(v), nil
}

func posValue(c byte) (int, bool) {
	if c >= '0' && c <= '9' {
		return int(c - '0'), true
	}
	if c >= 'A' && c <= 'Z' {
		return int(c-'A') + 10, true
	}
	return 0, false
}

func expandInsertString(raw []byte) ([]ruleOp, int, error) {
	if len(raw) < 4 || raw[0] != 'A' {
		return nil, 0, fmt.Errorf("bad insert-string rule")
	}
	atEnd := raw[1] == 'z'
	pos := 0
	if !atEnd {
		v, ok := posValue(raw[1])
		if !ok {
			return nil, 0, fmt.Errorf("bad position %q", raw[1])
		}
		pos = v
	}
	quote := raw[2]
	end := 3
	for end < len(raw) && raw[end] != quote {
		end++
	}
	if end >= len(raw) {
		return nil, 0, fmt.Errorf("unterminated insert string")
	}
	str := raw[3:end]
	if !atEnd && pos > 0 && len(str) > 0 && pos+len(str)-1 > 35 {
		return nil, 0, fmt.Errorf("insert string extends past position 35")
	}
	var ops []ruleOp
	if atEnd || pos >= 36 {
		for _, b := range str {
			ops = append(ops, ruleOp{code: '$', p0: b})
		}
	} else if pos == 0 {
		for j := len(str) - 1; j >= 0; j-- {
			ops = append(ops, ruleOp{code: '^', p0: str[j]})
		}
	} else {
		for j, b := range str {
			ops = append(ops, ruleOp{code: 'i', p0: byte(pos + j), p1: b})
		}
	}
	return ops, end + 1, nil
}

func applyRule(word []byte, r rule) ([]byte, bool) {
	var buf [rpPasswordSize]byte
	n, ok := applyRuleInto(buf[:], word, r)
	if !ok {
		return nil, false
	}
	out := make([]byte, n)
	copy(out, buf[:n])
	return out, true
}

func applyRuleInto(dst []byte, word []byte, r rule) (int, bool) {
	if len(word) > rpPasswordSize || len(dst) < rpPasswordSize {
		return 0, false
	}
	n := copy(dst[:len(word)], word)
	posMem := -1
	for _, op := range r.ops {
		next, ok := applyOp(dst, n, op, &posMem)
		if !ok {
			return 0, false
		}
		n = next
	}
	return n, true
}

func resolvePos(p byte, posMem *int) (int, bool) {
	if p == posSaved {
		if posMem == nil || *posMem < 0 {
			return 0, false
		}
		return *posMem, true
	}
	return int(p), true
}

func applyOp(buf []byte, n int, op ruleOp, posMem *int) (int, bool) {
	switch op.code {
	case ':', ' ', 'a':
		return n, true
	case 'l':
		for i := 0; i < n; i++ {
			if isUpper(buf[i]) {
				buf[i] ^= 0x20
			}
		}
		return n, true
	case 'u':
		for i := 0; i < n; i++ {
			if isLower(buf[i]) {
				buf[i] ^= 0x20
			}
		}
		return n, true
	case 'c':
		_, _ = applyOp(buf, n, ruleOp{code: 'l'}, posMem)
		if n > 0 && isLower(buf[0]) {
			buf[0] ^= 0x20
		}
		return n, true
	case 'C':
		_, _ = applyOp(buf, n, ruleOp{code: 'u'}, posMem)
		if n > 0 && isUpper(buf[0]) {
			buf[0] ^= 0x20
		}
		return n, true
	case 't':
		for i := 0; i < n; i++ {
			if isAlpha(buf[i]) {
				buf[i] ^= 0x20
			}
		}
		return n, true
	case 'S':
		for i := 0; i < n; i++ {
			buf[i] ^= cshift[buf[i]]
		}
		return n, true
	case 'T':
		pos, ok := resolvePos(op.p0, posMem)
		if !ok {
			return 0, false
		}
		if pos < n && isAlpha(buf[pos]) {
			buf[pos] ^= 0x20
		}
		return n, true
	case '3':
		occ, ok := resolvePos(op.p0, posMem)
		if !ok {
			return 0, false
		}
		seen := 0
		for i := 0; i < n; i++ {
			if buf[i] != op.p1 {
				continue
			}
			if seen == occ {
				if i+1 < n && isAlpha(buf[i+1]) {
					buf[i+1] ^= 0x20
				}
				break
			}
			seen++
		}
		return n, true
	case 'r':
		for l, rgt := 0, n-1; l < rgt; l, rgt = l+1, rgt-1 {
			buf[l], buf[rgt] = buf[rgt], buf[l]
		}
		return n, true
	case 'd':
		if n*2 >= rpPasswordSize {
			return n, true
		}
		copy(buf[n:n*2], buf[:n])
		return n * 2, true
	case 'p':
		times, ok := resolvePos(op.p0, posMem)
		if !ok {
			return 0, false
		}
		if n*(times+1) >= rpPasswordSize {
			return n, true
		}
		orig := n
		for i := 0; i < times; i++ {
			copy(buf[n:n+orig], buf[:orig])
			n += orig
		}
		return n, true
	case 'f':
		if n*2 >= rpPasswordSize {
			return n, true
		}
		copy(buf[n:n*2], buf[:n])
		for l, rgt := 0, n-1; l < rgt; l, rgt = l+1, rgt-1 {
			buf[n+l], buf[n+rgt] = buf[n+rgt], buf[n+l]
		}
		return n * 2, true
	case '{':
		if n > 1 {
			c := buf[0]
			copy(buf[:n-1], buf[1:n])
			buf[n-1] = c
		}
		return n, true
	case '}':
		if n > 1 {
			c := buf[n-1]
			copy(buf[1:n], buf[:n-1])
			buf[0] = c
		}
		return n, true
	case '$':
		if n+1 >= rpPasswordSize {
			return n, true
		}
		buf[n] = op.p0
		return n + 1, true
	case '^':
		if n+1 >= rpPasswordSize {
			return n, true
		}
		copy(buf[1:n+1], buf[:n])
		buf[0] = op.p0
		return n + 1, true
	case '[':
		return deleteAt(buf, n, 0), true
	case ']':
		pos := 0
		if n > 0 {
			pos = n - 1
		}
		return deleteAt(buf, n, pos), true
	case 'D':
		pos, ok := resolvePos(op.p0, posMem)
		if !ok {
			return 0, false
		}
		return deleteAt(buf, n, pos), true
	case 'x':
		pos, ok := resolvePos(op.p0, posMem)
		if !ok {
			return 0, false
		}
		ulen, ok := resolvePos(op.p1, posMem)
		if !ok {
			return 0, false
		}
		if pos >= n || pos+ulen > n {
			return n, true
		}
		copy(buf[:ulen], buf[pos:pos+ulen])
		return ulen, true
	case 'O':
		pos, ok := resolvePos(op.p0, posMem)
		if !ok {
			return 0, false
		}
		ulen, ok := resolvePos(op.p1, posMem)
		if !ok {
			return 0, false
		}
		if pos >= n || pos+ulen > n {
			return n, true
		}
		copy(buf[pos:n-ulen], buf[pos+ulen:n])
		return n - ulen, true
	case 'i':
		pos, ok := resolvePos(op.p0, posMem)
		if !ok {
			return 0, false
		}
		if pos > n || n+1 >= rpPasswordSize {
			return n, true
		}
		copy(buf[pos+1:n+1], buf[pos:n])
		buf[pos] = op.p1
		return n + 1, true
	case 'v':
		every, ok := resolvePos(op.p0, posMem)
		if !ok {
			return 0, false
		}
		return insertEvery(buf, n, every, op.p1), true
	case 'o':
		pos, ok := resolvePos(op.p0, posMem)
		if !ok {
			return 0, false
		}
		if pos >= n {
			return n, true
		}
		buf[pos] = op.p1
		return n, true
	case '\'':
		pos, ok := resolvePos(op.p0, posMem)
		if !ok {
			return 0, false
		}
		if pos >= n {
			return n, true
		}
		return pos, true
	case 's':
		for i := 0; i < n; i++ {
			if buf[i] == op.p0 {
				buf[i] = op.p1
			}
		}
		return n, true
	case 'N':
		occ, ok := resolvePos(op.p0, posMem)
		if !ok {
			return 0, false
		}
		cnt := 0
		for i := 0; i < n; i++ {
			if buf[i] != op.p1 {
				continue
			}
			if cnt == occ {
				buf[i] = op.p2
				break
			}
			cnt++
		}
		return n, true
	case '@':
		j := 0
		for i := 0; i < n; i++ {
			if buf[i] == op.p0 {
				continue
			}
			buf[j] = buf[i]
			j++
		}
		return j, true
	case 'z':
		extra, ok := resolvePos(op.p0, posMem)
		if !ok {
			return 0, false
		}
		if n == 0 || n+extra >= rpPasswordSize {
			return n, true
		}
		c := buf[0]
		copy(buf[extra:n+extra], buf[:n])
		for i := 0; i < extra; i++ {
			buf[i] = c
		}
		return n + extra, true
	case 'Z':
		extra, ok := resolvePos(op.p0, posMem)
		if !ok {
			return 0, false
		}
		if n == 0 || n+extra >= rpPasswordSize {
			return n, true
		}
		c := buf[n-1]
		for i := 0; i < extra; i++ {
			buf[n+i] = c
		}
		return n + extra, true
	case 'q':
		if n*2 >= rpPasswordSize {
			return n, true
		}
		for i := n - 1; i >= 0; i-- {
			buf[i*2] = buf[i]
			buf[i*2+1] = buf[i]
		}
		return n * 2, true
	case 'h':
		return toHex(buf, n, false), true
	case 'H':
		return toHex(buf, n, true), true
	case 'k':
		if n >= 2 {
			buf[0], buf[1] = buf[1], buf[0]
		}
		return n, true
	case 'K':
		if n >= 2 {
			buf[n-1], buf[n-2] = buf[n-2], buf[n-1]
		}
		return n, true
	case '*':
		l, ok := resolvePos(op.p0, posMem)
		if !ok {
			return 0, false
		}
		rgt, ok := resolvePos(op.p1, posMem)
		if !ok {
			return 0, false
		}
		if l < n && rgt < n {
			buf[l], buf[rgt] = buf[rgt], buf[l]
		}
		return n, true
	case 'L':
		pos, ok := resolvePos(op.p0, posMem)
		if !ok {
			return 0, false
		}
		if pos < n {
			buf[pos] <<= 1
		}
		return n, true
	case 'R':
		pos, ok := resolvePos(op.p0, posMem)
		if !ok {
			return 0, false
		}
		if pos < n {
			buf[pos] >>= 1
		}
		return n, true
	case '+':
		pos, ok := resolvePos(op.p0, posMem)
		if !ok {
			return 0, false
		}
		if pos < n {
			buf[pos]++
		}
		return n, true
	case '-':
		pos, ok := resolvePos(op.p0, posMem)
		if !ok {
			return 0, false
		}
		if pos < n {
			buf[pos]--
		}
		return n, true
	case 'B':
		pos, ok := resolvePos(op.p0, posMem)
		if !ok {
			return 0, false
		}
		if pos < n {
			buf[pos] += op.p1
		}
		return n, true
	case '.':
		pos, ok := resolvePos(op.p0, posMem)
		if !ok {
			return 0, false
		}
		if pos+1 < n {
			buf[pos] = buf[pos+1]
		}
		return n, true
	case ',':
		pos, ok := resolvePos(op.p0, posMem)
		if !ok {
			return 0, false
		}
		if pos > 0 && pos < n {
			buf[pos] = buf[pos-1]
		}
		return n, true
	case 'y':
		k, ok := resolvePos(op.p0, posMem)
		if !ok {
			return 0, false
		}
		if k > n || n+k >= rpPasswordSize {
			return n, true
		}
		copy(buf[k:n+k], buf[:n])
		return n + k, true
	case 'Y':
		k, ok := resolvePos(op.p0, posMem)
		if !ok {
			return 0, false
		}
		if k > n || n+k >= rpPasswordSize {
			return n, true
		}
		copy(buf[n:n+k], buf[n-k:n])
		return n + k, true
	case 'e':
		titleSep(buf, n, op.p0)
		return n, true
	case 'E':
		titleSep(buf, n, ' ')
		return n, true
	case '<':
		lim, ok := resolvePos(op.p0, posMem)
		if !ok {
			return 0, false
		}
		if n > lim {
			return 0, false
		}
		return n, true
	case '>':
		lim, ok := resolvePos(op.p0, posMem)
		if !ok {
			return 0, false
		}
		if n < lim {
			return 0, false
		}
		return n, true
	case '_':
		lim, ok := resolvePos(op.p0, posMem)
		if !ok {
			return 0, false
		}
		if n != lim {
			return 0, false
		}
		return n, true
	case '!':
		for i := 0; i < n; i++ {
			if buf[i] == op.p0 {
				return 0, false
			}
		}
		return n, true
	case '/':
		for i := 0; i < n; i++ {
			if buf[i] == op.p0 {
				*posMem = i
				return n, true
			}
		}
		return 0, false
	case '(':
		if n == 0 || buf[0] != op.p0 {
			return 0, false
		}
		return n, true
	case ')':
		if n == 0 || buf[n-1] != op.p0 {
			return 0, false
		}
		return n, true
	case '=':
		pos, ok := resolvePos(op.p0, posMem)
		if !ok {
			return 0, false
		}
		if pos >= n || buf[pos] != op.p1 {
			return 0, false
		}
		return n, true
	case '%':
		need, ok := resolvePos(op.p0, posMem)
		if !ok {
			return 0, false
		}
		if need+1 > n {
			return 0, false
		}
		count := 0
		for i := 0; i < n && count < need; i++ {
			if buf[i] != op.p1 {
				continue
			}
			count++
			*posMem = i
		}
		if count < need {
			return 0, false
		}
		return n, true
	default:
		return n, true
	}
}

func insertEvery(buf []byte, n, every int, c byte) int {
	if every == 0 || every >= n+1 {
		return n
	}
	outLen := n + (n-(n%every))/every
	if outLen >= rpPasswordSize {
		return n
	}
	src, dest := n, outLen
	for src > 0 {
		if src%every == 0 {
			dest--
			buf[dest] = c
		}
		dest--
		src--
		buf[dest] = buf[src]
	}
	return outLen
}

func toHex(buf []byte, n int, upper bool) int {
	if n*2 >= rpPasswordSize {
		return n
	}
	tbl := "0123456789abcdef"
	if upper {
		tbl = "0123456789ABCDEF"
	}
	for pos := n - 1; pos >= 0; pos-- {
		buf[pos*2+1] = tbl[buf[pos]&15]
		buf[pos*2] = tbl[buf[pos]>>4]
	}
	return n * 2
}

func titleSep(buf []byte, n int, sep byte) {
	upperNext := true
	for i := 0; i < n; i++ {
		if buf[i] == sep {
			upperNext = true
			continue
		}
		if upperNext {
			upperNext = false
			if isLower(buf[i]) {
				buf[i] ^= 0x20
			}
		} else if isUpper(buf[i]) {
			buf[i] ^= 0x20
		}
	}
	if n > 0 && isLower(buf[0]) {
		buf[0] ^= 0x20
	}
}

func deleteAt(buf []byte, n, pos int) int {
	if pos >= n {
		return n
	}
	copy(buf[pos:n-1], buf[pos+1:n])
	return n - 1
}

func isLower(c byte) bool { return c >= 'a' && c <= 'z' }
func isUpper(c byte) bool { return c >= 'A' && c <= 'Z' }
func isAlpha(c byte) bool { return isLower(c) || isUpper(c) }

func isHexByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func hexByte(a, b byte) byte {
	return hexNibble(a)<<4 | hexNibble(b)
}

func hexNibble(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}

func trimSpace(s string) string {
	i := 0
	j := len(s)
	for i < j && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r') {
		i++
	}
	for j > i && (s[j-1] == ' ' || s[j-1] == '\t' || s[j-1] == '\r') {
		j--
	}
	return s[i:j]
}

func packRules(rules []rule) []byte {
	out := make([]byte, len(rules)*ruleStride)
	for i, r := range rules {
		base := i * ruleStride
		n := len(r.ops)
		if n > rpRulesMax {
			n = rpRulesMax
		}
		out[base] = byte(n)
		for j := 0; j < n; j++ {
			off := base + 1 + j*ruleOpBytes
			out[off] = r.ops[j].code
			out[off+1] = r.ops[j].p0
			out[off+2] = r.ops[j].p1
			out[off+3] = r.ops[j].p2
		}
	}
	return out
}
