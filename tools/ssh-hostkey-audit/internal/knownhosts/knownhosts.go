// Package knownhosts reads OpenSSH known_hosts files (sshd(8) "SSH_KNOWN_HOSTS
// FILE FORMAT"): host patterns with wildcards and negation, hashed host
// names (HashKnownHosts), non-standard ports in "[host]:port" form and the
// @cert-authority and @revoked markers.
package knownhosts

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/ssh-hostkey-audit/internal/sshkey"
)

// Markers.
const (
	MarkerNone          = ""
	MarkerCertAuthority = "@cert-authority"
	MarkerRevoked       = "@revoked"
)

// Entry is one known_hosts line.
type Entry struct {
	File     string
	Line     int
	Marker   string
	Patterns string // raw host field
	KeyType  string
	Blob     []byte
	Key      *sshkey.PublicKey // nil if the key could not be decoded
}

// Where returns file:line.
func (e *Entry) Where() string { return e.File + ":" + strconv.Itoa(e.Line) }

// DB is a set of known_hosts entries.
type DB struct {
	Entries  []*Entry
	Warnings []string
}

// LoadFiles reads several files; missing files are errors.
func LoadFiles(paths []string) (*DB, error) {
	db := &DB{}
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			return nil, err
		}
		err = db.Read(f, p)
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
	}
	return db, nil
}

// Read parses known_hosts content.
func (db *DB) Read(r io.Reader, name string) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		e, err := parseLine(line)
		if err != nil {
			db.Warnings = append(db.Warnings, fmt.Sprintf("%s:%d: %v (line ignored)", name, n, err))
			continue
		}
		e.File, e.Line = name, n
		db.Entries = append(db.Entries, e)
	}
	return sc.Err()
}

func parseLine(line string) (*Entry, error) {
	f := strings.Fields(line)
	e := &Entry{}
	if len(f) > 0 && strings.HasPrefix(f[0], "@") {
		switch f[0] {
		case MarkerCertAuthority, MarkerRevoked:
			e.Marker = f[0]
		default:
			return nil, fmt.Errorf("unknown marker %q", f[0])
		}
		f = f[1:]
	}
	if len(f) < 3 {
		return nil, fmt.Errorf("expected \"hosts keytype key\", got %d fields", len(f))
	}
	e.Patterns, e.KeyType = f[0], f[1]
	blob, err := base64.StdEncoding.DecodeString(f[2])
	if err != nil {
		return nil, fmt.Errorf("invalid base64 key: %v", err)
	}
	e.Blob = blob
	k, err := sshkey.Parse(blob)
	if err != nil {
		return nil, fmt.Errorf("invalid %s key: %v", e.KeyType, err)
	}
	if k.Type != e.KeyType {
		return nil, fmt.Errorf("key type field %q does not match the %s key", e.KeyType, k.Type)
	}
	e.Key = k
	return e, nil
}

// HostString returns the name OpenSSH looks up: "host" on port 22,
// "[host]:port" otherwise.
func HostString(host string, port int) string {
	if port == 22 {
		return host
	}
	return "[" + host + "]:" + strconv.Itoa(port)
}

// Matches reports whether the entry applies to any of the names (each
// already in HostString form).
func (e *Entry) Matches(names ...string) bool {
	for _, n := range names {
		if matchHostField(e.Patterns, strings.ToLower(n)) {
			return true
		}
	}
	return false
}

func matchHostField(field, name string) bool {
	if strings.HasPrefix(field, "|1|") {
		return matchHashed(field, name)
	}
	matched := false
	for _, p := range strings.Split(field, ",") {
		neg := strings.HasPrefix(p, "!")
		if neg {
			p = p[1:]
		}
		if Wildcard(strings.ToLower(p), name) {
			if neg {
				return false
			}
			matched = true
		}
	}
	return matched
}

func matchHashed(field, name string) bool {
	parts := strings.Split(field, "|")
	// "", "1", salt, hash
	if len(parts) != 4 {
		return false
	}
	salt, err1 := base64.StdEncoding.DecodeString(parts[2])
	want, err2 := base64.StdEncoding.DecodeString(parts[3])
	if err1 != nil || err2 != nil {
		return false
	}
	return bytes.Equal(HashName(salt, name), want)
}

// HashName computes the HashKnownHosts digest HMAC-SHA1(salt, name).
func HashName(salt []byte, name string) []byte {
	m := hmac.New(sha1.New, salt)
	m.Write([]byte(name))
	return m.Sum(nil)
}

// HashedField builds "|1|salt|hash" for a name.
func HashedField(salt []byte, name string) string {
	return "|1|" + base64.StdEncoding.EncodeToString(salt) + "|" + base64.StdEncoding.EncodeToString(HashName(salt, name))
}

// Wildcard implements OpenSSH match_pattern ('*' and '?').
func Wildcard(p, s string) bool {
	// Iterative glob with backtracking on the last '*'.
	pi, si, star, mark := 0, 0, -1, 0
	for si < len(s) {
		switch {
		case pi < len(p) && (p[pi] == '?' || p[pi] == s[si]):
			pi++
			si++
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, si
			pi++
		case star >= 0:
			pi = star + 1
			mark++
			si = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// Lookup returns the entries that apply to a host (by any of names).
func (db *DB) Lookup(names ...string) []*Entry {
	var out []*Entry
	for _, e := range db.Entries {
		if e.Matches(names...) {
			out = append(out, e)
		}
	}
	return out
}

// Revoked returns the @revoked entry matching the host for a key blob
// (usually written with the "*" pattern so that it applies everywhere).
func (db *DB) Revoked(blob []byte, names ...string) *Entry {
	for _, e := range db.Entries {
		if e.Marker == MarkerRevoked && bytes.Equal(e.Key.PlainBlob(), blob) && e.Matches(names...) {
			return e
		}
	}
	return nil
}
