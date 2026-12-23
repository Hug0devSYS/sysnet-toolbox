package zone

import (
	"fmt"
	"strings"
)

// token is one field of a logical line.
type token struct {
	text   string // raw text; escapes are kept, quotes removed
	quoted bool
	line   int
}

// logicalLine is one entry of a zone file: the fields of a physical line,
// or of several lines joined by parentheses.
type logicalLine struct {
	tokens       []token
	leadingBlank bool // the entry starts with white space (owner omitted)
	line         int  // first physical line
	lastLine     int
	comments     []string
}

// lexError is a syntax error found while splitting the file.
type lexError struct {
	line int
	msg  string
}

func (e *lexError) Error() string { return fmt.Sprintf("line %d: %s", e.line, e.msg) }

// lex splits a zone file into logical lines (RFC 1035 5.1). Errors are
// reported per line and lexing resumes at the next physical line.
func lex(src string) ([]logicalLine, []*lexError) {
	var out []logicalLine
	var errs []*lexError
	line := 1
	depth := 0
	parenLine := 0
	cur := logicalLine{line: 1}
	startOfLine := true
	i := 0
	flush := func() {
		if len(cur.tokens) > 0 {
			cur.lastLine = line
			out = append(out, cur)
		}
		cur = logicalLine{line: line + 1}
	}
	for i < len(src) {
		c := src[i]
		switch {
		case c == '\n':
			if depth == 0 {
				flush()
			}
			line++
			startOfLine = true
			i++
			continue
		case c == ' ' || c == '\t' || c == '\r':
			if startOfLine && depth == 0 && len(cur.tokens) == 0 && c != '\r' {
				cur.leadingBlank = true
			}
			i++
			continue
		case c == ';':
			j := strings.IndexByte(src[i:], '\n')
			end := len(src)
			if j >= 0 {
				end = i + j
			}
			cur.comments = append(cur.comments, src[i+1:end])
			i = end
			continue
		case c == '(':
			if depth == 0 {
				parenLine = line
			}
			depth++
			i++
			startOfLine = false
			continue
		case c == ')':
			if depth == 0 {
				errs = append(errs, &lexError{line, "unbalanced ')'"})
			} else {
				depth--
			}
			i++
			startOfLine = false
			continue
		case c == '"':
			j := i + 1
			var b strings.Builder
			closed := false
			for j < len(src) {
				if src[j] == '\\' && j+1 < len(src) {
					b.WriteByte(src[j])
					b.WriteByte(src[j+1])
					j += 2
					continue
				}
				if src[j] == '"' {
					closed = true
					break
				}
				if src[j] == '\n' {
					break
				}
				b.WriteByte(src[j])
				j++
			}
			if !closed {
				errs = append(errs, &lexError{line, "unterminated quoted string"})
				// Drop the rest of the physical line.
				cur = logicalLine{line: line + 1}
				depth = 0
				for j < len(src) && src[j] != '\n' {
					j++
				}
				i = j
				continue
			}
			if len(cur.tokens) == 0 {
				cur.line = line
			}
			cur.tokens = append(cur.tokens, token{text: b.String(), quoted: true, line: line})
			i = j + 1
			startOfLine = false
			continue
		}
		// Unquoted word: up to white space or a special character; a
		// backslash escapes the next character (kept in the raw text).
		j := i
		for j < len(src) {
			d := src[j]
			if d == '\\' && j+1 < len(src) && src[j+1] != '\n' {
				j += 2
				continue
			}
			if d == ' ' || d == '\t' || d == '\r' || d == '\n' || d == ';' || d == '(' || d == ')' || d == '"' {
				break
			}
			j++
		}
		if len(cur.tokens) == 0 {
			cur.line = line
		}
		cur.tokens = append(cur.tokens, token{text: src[i:j], line: line})
		startOfLine = false
		i = j
	}
	if depth > 0 {
		errs = append(errs, &lexError{parenLine, "unbalanced '(' (missing ')' before end of file)"})
		cur = logicalLine{}
	}
	if len(cur.tokens) > 0 {
		cur.lastLine = line
		out = append(out, cur)
	}
	return out, errs
}
