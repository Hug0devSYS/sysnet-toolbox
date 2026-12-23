package dnsname

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	origin := MustParse("example.com.")
	cases := []struct {
		in, want string
		rel      bool
	}{
		{"@", "example.com.", true},
		{"www", "www.example.com.", true},
		{"www.example.org.", "www.example.org.", false},
		{".", ".", false},
		{`a\.b`, `a\.b.example.com.`, true},
		{`a\032b.`, `a\032b.`, false},
		{`\065bc.`, "Abc.", false},
		{"WWW.Example.COM.", "WWW.Example.COM.", false},
	}
	for _, c := range cases {
		n, rel, err := Parse(c.in, origin)
		if err != nil {
			t.Fatalf("Parse(%q): %v", c.in, err)
		}
		if n.String() != c.want || rel != c.rel {
			t.Errorf("Parse(%q) = %q rel=%v, want %q rel=%v", c.in, n, rel, c.want, c.rel)
		}
	}
}

func TestParseErrors(t *testing.T) {
	cases := map[string]error{
		"a..b.":                       ErrEmptyLabel,
		"":                            ErrEmptyLabel,
		".a.":                         ErrEmptyLabel,
		strings.Repeat("a", 64) + ".": ErrLabelLength,
		`a\`:                          ErrEscape,
		`a\25`:                        ErrEscape,
		`a\256.`:                      ErrEscape,
	}
	for in, want := range cases {
		if _, _, err := Parse(in, Root); !errors.Is(err, want) {
			t.Errorf("Parse(%q) error = %v, want %v", in, err, want)
		}
	}
	long := strings.Repeat(strings.Repeat("a", 63)+".", 4) // 4*64+1 = 257 octets
	if _, _, err := Parse(long, Root); !errors.Is(err, ErrNameLength) {
		t.Errorf("long name: %v", err)
	}
	ok := strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("a", 61) + "." // 255 octets
	if _, _, err := Parse(ok, Root); err != nil {
		t.Errorf("255-octet name rejected: %v", err)
	}
}

func TestCompare(t *testing.T) {
	a := MustParse("WWW.Example.com.")
	b := MustParse("www.example.COM.")
	if !a.Equal(b) || a.Key() != b.Key() {
		t.Fatal("names should be equal regardless of case")
	}
	if !a.IsSubdomainOf(MustParse("example.com.")) || !a.IsSubdomainOf(Root) || !a.IsSubdomainOf(a) {
		t.Fatal("IsSubdomainOf")
	}
	if MustParse("notexample.com.").IsSubdomainOf(MustParse("example.com.")) {
		t.Fatal("label boundary not respected")
	}
	if got := strings.Join(a.RelativeTo(MustParse("com.")), "."); got != "WWW.Example" {
		t.Fatalf("RelativeTo = %q", got)
	}
	if a.Parent().Key() != "example.com." || Root.Parent().Key() != "." {
		t.Fatal("Parent")
	}
	if MustParse("x.y.z.").Ancestor(2).Key() != "y.z." {
		t.Fatal("Ancestor")
	}
}

func TestKeyEscapes(t *testing.T) {
	n, _, err := Parse(`a\.b\;c\ d\@\$.`, Root)
	if err != nil {
		t.Fatal(err)
	}
	if n.NumLabels() != 1 {
		t.Fatalf("labels = %d", n.NumLabels())
	}
	back, _, err := Parse(n.String(), Root)
	if err != nil || !back.Equal(n) {
		t.Fatalf("round trip %q: %v", n.String(), err)
	}
}

func TestWire(t *testing.T) {
	got := MustParse("Ab.C.").Wire(true)
	want := []byte{2, 'a', 'b', 1, 'c', 0}
	if !bytes.Equal(got, want) {
		t.Fatalf("Wire = %v", got)
	}
	if !bytes.Equal(Root.Wire(false), []byte{0}) {
		t.Fatal("root wire")
	}
}

func TestIsHostname(t *testing.T) {
	for in, want := range map[string]bool{
		"www.example.com.": true, "a-b.example.": true, "_dmarc.example.": false,
		"-a.example.": false, "a-.example.": false, "*.example.": false, "a_b.example.": false,
	} {
		if ok, _ := MustParse(in).IsHostname(false); ok != want {
			t.Errorf("IsHostname(%q) = %v", in, ok)
		}
	}
	if ok, _ := MustParse("*.example.").IsHostname(true); !ok {
		t.Error("wildcard should be accepted")
	}
}
