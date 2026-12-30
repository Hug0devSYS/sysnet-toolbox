// Package dnsname implements absolute DNS domain names as used in zone
// files: parsing of the presentation format (RFC 1035 5.1, including \X and
// \DDD escapes), case-insensitive comparison and canonical keys.
//
// Copied from zonelint (each tool is a standalone module).
package dnsname

import (
	"errors"
	"fmt"
	"strings"
)

// Name is an absolute domain name. Labels are stored as raw bytes in their
// original case, the most specific label first. The root name has no label.
type Name struct {
	labels []string
	// key is the canonical lowercase presentation form, computed once;
	// ends[i] is the length of the key suffix that starts at label i, so
	// the key of an ancestor is a substring of the key.
	key  string
	ends []int
}

// Root is the root name ".".
var Root = Name{}

// Errors returned by Parse.
var (
	ErrEmptyLabel  = errors.New("empty label")
	ErrLabelLength = errors.New("label longer than 63 octets")
	ErrNameLength  = errors.New("name longer than 255 octets")
	ErrEscape      = errors.New("invalid escape sequence")
)

// Parse parses a name in presentation format. A name that does not end with
// an unescaped dot is relative and is completed with origin; "@" is origin.
// The second result reports whether the name was written relative.
func Parse(s string, origin Name) (Name, bool, error) {
	if s == "" {
		return Name{}, false, ErrEmptyLabel
	}
	if s == "@" {
		return origin, true, nil
	}
	if s == "." {
		return Root, false, nil
	}
	var labels []string
	var cur []byte
	absolute := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\':
			if i+1 >= len(s) {
				return Name{}, false, ErrEscape
			}
			if isDigit(s[i+1]) {
				if i+3 >= len(s) || !isDigit(s[i+2]) || !isDigit(s[i+3]) {
					return Name{}, false, ErrEscape
				}
				v := int(s[i+1]-'0')*100 + int(s[i+2]-'0')*10 + int(s[i+3]-'0')
				if v > 255 {
					return Name{}, false, ErrEscape
				}
				cur = append(cur, byte(v))
				i += 3
			} else {
				cur = append(cur, s[i+1])
				i++
			}
		case c == '.':
			if len(cur) == 0 {
				return Name{}, false, ErrEmptyLabel
			}
			labels = append(labels, string(cur))
			cur = nil
			if i == len(s)-1 {
				absolute = true
			}
		default:
			cur = append(cur, c)
		}
	}
	if len(cur) > 0 {
		labels = append(labels, string(cur))
	}
	rel := !absolute
	if rel {
		labels = append(labels, origin.labels...)
	}
	n := Name{labels: labels}
	if err := n.validate(); err != nil {
		return Name{}, false, err
	}
	n.index()
	return n, rel, nil
}

// MustParse parses an absolute name and panics on error (tests, constants).
func MustParse(s string) Name {
	n, _, err := Parse(s, Root)
	if err != nil {
		panic(fmt.Sprintf("dnsname.MustParse(%q): %v", s, err))
	}
	return n
}

// FromLabels builds a name from raw labels (most specific first).
func FromLabels(labels ...string) (Name, error) {
	n := Name{labels: append([]string(nil), labels...)}
	if err := n.validate(); err != nil {
		return n, err
	}
	n.index()
	return n, nil
}

// index computes the canonical key and the label offsets.
func (n *Name) index() {
	n.key = n.format(true)
	n.ends = make([]int, len(n.labels))
	pos := 0
	for i, l := range n.labels {
		n.ends[i] = len(n.key) - pos
		pos += len(formatLabel(l, true)) + 1
	}
}

func (n Name) validate() error {
	total := 1
	for _, l := range n.labels {
		if l == "" {
			return ErrEmptyLabel
		}
		if len(l) > 63 {
			return ErrLabelLength
		}
		total += len(l) + 1
	}
	if total > 255 {
		return ErrNameLength
	}
	return nil
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// Labels returns a copy of the labels, most specific first.
func (n Name) Labels() []string { return append([]string(nil), n.labels...) }

// NumLabels returns the number of labels (0 for the root).
func (n Name) NumLabels() int { return len(n.labels) }

// Label returns label i (0 is the most specific).
func (n Name) Label(i int) string { return n.labels[i] }

// IsRoot reports whether n is the root name.
func (n Name) IsRoot() bool { return len(n.labels) == 0 }

// Parent returns the name without its first label (root stays root).
func (n Name) Parent() Name {
	if len(n.labels) == 0 {
		return n
	}
	return n.Ancestor(len(n.labels) - 1)
}

// Child prepends a label.
func (n Name) Child(label string) (Name, error) {
	return FromLabels(append([]string{label}, n.labels...)...)
}

// Ancestor returns the ancestor of n with k labels (k <= NumLabels).
func (n Name) Ancestor(k int) Name {
	if k == 0 {
		return Root
	}
	i := len(n.labels) - k
	return Name{labels: n.labels[i:], key: n.key[len(n.key)-n.ends[i]:], ends: n.ends[i:]}
}

// IsWildcard reports whether the first label is "*".
func (n Name) IsWildcard() bool { return len(n.labels) > 0 && n.labels[0] == "*" }

// Equal compares two names case-insensitively (ASCII only, RFC 4343).
func (n Name) Equal(o Name) bool { return n.Key() == o.Key() }

// IsSubdomainOf reports whether n is equal to or below o.
func (n Name) IsSubdomainOf(o Name) bool {
	if len(o.labels) == 0 {
		return true
	}
	if len(n.labels) < len(o.labels) {
		return false
	}
	i := len(n.labels) - len(o.labels)
	return n.ends[i] == len(o.key) && strings.HasSuffix(n.key, o.key)
}

// RelativeTo returns the labels of n above o (n must be a subdomain of o).
func (n Name) RelativeTo(o Name) []string {
	return append([]string(nil), n.labels[:len(n.labels)-len(o.labels)]...)
}

func lower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

// String returns the name in presentation format with a trailing dot.
func (n Name) String() string { return n.format(false) }

// Key returns a canonical (lowercase) presentation string usable as a map
// key: two names are Equal exactly when their keys are equal.
func (n Name) Key() string {
	if n.key == "" {
		return "."
	}
	return n.key
}

func (n Name) format(fold bool) string {
	if len(n.labels) == 0 {
		return "."
	}
	var b strings.Builder
	for _, l := range n.labels {
		b.WriteString(formatLabel(l, fold))
		b.WriteByte('.')
	}
	return b.String()
}

func formatLabel(l string, fold bool) string {
	plain := true
	for i := 0; i < len(l); i++ {
		c := l[i]
		if c <= ' ' || c >= 0x7f || c == '.' || c == '\\' || c == '"' || c == '(' || c == ')' || c == ';' || c == '@' || c == '$' || (fold && c >= 'A' && c <= 'Z') {
			plain = false
			break
		}
	}
	if plain {
		return l
	}
	var b strings.Builder
	for i := 0; i < len(l); i++ {
		c := l[i]
		if fold {
			c = lower(c)
		}
		switch {
		case c == '.' || c == '\\' || c == '"' || c == '(' || c == ')' || c == ';' || c == '@' || c == '$':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c <= ' ' || c >= 0x7f:
			fmt.Fprintf(&b, "\\%03d", c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// Wire returns the uncompressed wire format. With canonical set, ASCII
// letters are lowercased (RFC 4034 6.2).
func (n Name) Wire(canonical bool) []byte {
	out := make([]byte, 0, 64)
	for _, l := range n.labels {
		out = append(out, byte(len(l)))
		for i := 0; i < len(l); i++ {
			c := l[i]
			if canonical {
				c = lower(c)
			}
			out = append(out, c)
		}
	}
	return append(out, 0)
}

// IsHostname reports whether every label follows the LDH rule of
// RFC 952/1123 (letters, digits, hyphens, not starting or ending with a
// hyphen). A leading "*" label is accepted when allowWildcard is set.
// The first offending label is returned.
func (n Name) IsHostname(allowWildcard bool) (bool, string) {
	for i, l := range n.labels {
		if i == 0 && allowWildcard && l == "*" {
			continue
		}
		if l[0] == '-' || l[len(l)-1] == '-' {
			return false, l
		}
		for j := 0; j < len(l); j++ {
			c := l[j]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false, l
			}
		}
	}
	return true, ""
}
