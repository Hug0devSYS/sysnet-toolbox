package knownhosts

import (
	"strings"
	"testing"
)

const (
	edKey  = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBM96m3LbMuYyxEWxojHC+oClxxAjsJaBrxxsnccNDfo"
	rsaKey = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDq7JW+oVRj+DMuQoZJbIvdBPjAYqLxb3JrHsNnlOLxCHYNPtct38iCc5WxbyhEp1EF84Jc5FQZPYu/fwpFiyp8gbXkZcu4rDAa2+pu/gssQS1CU0KjSNb8uqaINk52tz1PQh30jOjPUq/A/WdnBgX4IV9rouACCI498SeTW59pBqH/0fqdydo+jV4kXfEoDnSpRK8frkgiOjfzPcrr0WwsU0Jq4JE1ps2wDn2Qon3R/vLbhhofz1ocgjOpqgmx0Gc7nnd3rFok5Eqvbku/ZnimTc+Zawhh/de5O1wgbDiFXQyM4aR87Dl2HNwEWtGUd8YfwXFrIf0O7XjvUI508L+p"
	// Produced by OpenSSH 9.6 "ssh-keygen -H" for [web01.example.net]:2222.
	hashedLine = "|1|fEw7KOijJ8Hkx/GsP0CK3mGpeQ4=|ZXaFhNyec3gcjGxWHWzUvibXbeg= " + edKey
)

func load(t *testing.T, content string) *DB {
	t.Helper()
	db := &DB{}
	if err := db.Read(strings.NewReader(content), "kh"); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestHashedEntryFromOpenSSH(t *testing.T) {
	db := load(t, hashedLine+"\n")
	if len(db.Lookup(HostString("web01.example.net", 2222))) != 1 {
		t.Fatal("hashed entry not matched")
	}
	if len(db.Lookup(HostString("web01.example.net", 22), "[web01.example.net]:2223")) != 0 {
		t.Fatal("hashed entry matched the wrong port")
	}
	if len(db.Lookup("WEB01.example.net")) != 0 {
		t.Fatal("hashed entry matched without brackets")
	}
	if got := HashedField([]byte("salt"), "x"); !strings.HasPrefix(got, "|1|c2FsdA==|") || !matchHashed(got, "x") || matchHashed(got, "y") {
		t.Fatalf("HashedField %q", got)
	}
}

func TestPatterns(t *testing.T) {
	db := load(t, strings.Join([]string{
		"# comment",
		"",
		"web*.example.net,!web9.example.net " + edKey + " comment here",
		"[bastion.example.net]:2222,192.0.2.10 " + rsaKey,
		"db?.example.net " + rsaKey,
		"@cert-authority *.example.net " + edKey,
		"@revoked * " + rsaKey,
	}, "\n"))
	if len(db.Warnings) != 0 {
		t.Fatalf("warnings: %v", db.Warnings)
	}
	cases := map[string]int{
		"web1.example.net":           3, // pattern + CA + revoked
		"WEB1.Example.NET":           3,
		"web9.example.net":           2, // negated, still CA + revoked
		"[bastion.example.net]:2222": 2, // entry + revoked
		"bastion.example.net":        2, // CA + revoked (port 22)
		"192.0.2.10":                 2,
		"db1.example.net":            3,
		"db12.example.net":           2,
		"other.org":                  1,
		"[web1.example.net]:2222":    1, // only "*"
	}
	for name, want := range cases {
		if got := len(db.Lookup(name)); got != want {
			t.Errorf("%s: %d entries, want %d", name, got, want)
		}
	}
	e := db.Lookup("192.0.2.10")[0]
	if e.Where() != "kh:4" || e.KeyType != "ssh-rsa" || e.Marker != MarkerNone {
		t.Fatalf("entry %+v", e)
	}
	if db.Revoked(e.Key.PlainBlob(), "anything") == nil {
		t.Fatal("revoked key not found")
	}
	if db.Revoked(db.Lookup("web1.example.net")[0].Key.PlainBlob(), "web1.example.net") != nil {
		t.Fatal("non-revoked key reported revoked")
	}
}

func TestInvalidLines(t *testing.T) {
	db := load(t, strings.Join([]string{
		"host",
		"host ssh-ed25519 !!!notbase64",
		"host ssh-rsa " + strings.Fields(edKey)[1], // type mismatch
		"@foo host " + edKey,
		"host ssh-ed25519 AAAA",
		"good " + edKey,
	}, "\n"))
	if len(db.Entries) != 1 || len(db.Warnings) != 5 {
		t.Fatalf("entries %d warnings %v", len(db.Entries), db.Warnings)
	}
	if !strings.HasPrefix(db.Warnings[0], "kh:1:") {
		t.Fatalf("warning location %q", db.Warnings[0])
	}
}

func TestWildcard(t *testing.T) {
	for _, c := range []struct {
		p, s string
		want bool
	}{
		{"*", "", true}, {"*", "abc", true}, {"a*c", "abbbc", true}, {"a*c", "abcd", false},
		{"?", "a", true}, {"?", "", false}, {"*.example.net", "example.net", false},
		{"*.example.net", "a.b.example.net", true}, {"a**b", "ab", true}, {"*a*b*", "xxaxxbxx", true},
		{"[10.0.0.?]:22?2", "[10.0.0.5]:2202", true},
	} {
		if got := Wildcard(c.p, c.s); got != c.want {
			t.Errorf("Wildcard(%q,%q)=%v", c.p, c.s, got)
		}
	}
}

func TestHostString(t *testing.T) {
	if HostString("h", 22) != "h" || HostString("2001:db8::1", 2222) != "[2001:db8::1]:2222" {
		t.Fatal("HostString")
	}
}
