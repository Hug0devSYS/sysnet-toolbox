package ct

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"time"
)

// SavedFormat is the format version written by Save.
const SavedFormat = 1

// Saved is the document written by --save and read back by --input.
type Saved struct {
	Format  int       `json:"ct_watch_certs"`
	SavedAt time.Time `json:"saved_at"`
	Domains []string  `json:"domains"`
	Certs   []*Cert   `json:"certs"`
}

// Save writes certs to path (mode 0644, written to a temporary file and
// renamed).
func Save(path string, domains []string, certs []*Cert, now time.Time) error {
	doc := Saved{Format: SavedFormat, SavedAt: now.UTC(), Domains: domains, Certs: certs}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(path, append(b, '\n'), 0o644)
}

// WriteFileAtomic writes data to a temporary file next to path and renames
// it over path.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	f, err := os.CreateTemp(dirOf(path), ".ct-watch-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, werr := f.Write(data)
	cerr := f.Close()
	if werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Chmod(tmp, perm)
	}
	if werr == nil {
		werr = os.Rename(tmp, path)
	}
	if werr != nil {
		os.Remove(tmp)
	}
	return werr
}

func dirOf(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if os.IsPathSeparator(path[i]) {
			if i == 0 {
				return path[:1]
			}
			return path[:i]
		}
	}
	return "."
}

// maxInputSize bounds files read with LoadFile.
const maxInputSize = 512 << 20

// LoadFile reads certificates from a file in any supported format,
// detected from its content:
//   - a document written by --save;
//   - a crt.sh JSON answer (array of objects with "name_value");
//   - a Cert Spotter issuances page (array of objects with "dns_names" or
//     "tbs_sha256");
//   - PEM certificates or precertificates (any number of blocks).
//
// Expired certificates are kept; the caller filters them.
func LoadFile(path string) ([]*Cert, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.IsDir() {
		return nil, fmt.Errorf("%s is a directory", path)
	}
	if st.Size() > maxInputSize {
		return nil, fmt.Errorf("%s: larger than %d bytes", path, maxInputSize)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b, "file:"+path)
}

// Parse detects the format of b (see LoadFile) and decodes it.
func Parse(b []byte, source string) ([]*Cert, error) {
	t := bytes.TrimSpace(b)
	switch {
	case len(t) == 0:
		return nil, errors.New("empty input")
	case bytes.HasPrefix(t, []byte("-----BEGIN")):
		return parsePEM(t, source)
	case t[0] == '{':
		var doc Saved
		if err := json.Unmarshal(t, &doc); err != nil {
			return nil, fmt.Errorf("decoding saved certificates: %w", err)
		}
		if doc.Format == 0 {
			return nil, errors.New(`JSON object without "ct_watch_certs": not a file written by --save`)
		}
		if doc.Format > SavedFormat {
			return nil, fmt.Errorf("saved format %d is newer than this version supports (%d)", doc.Format, SavedFormat)
		}
		for i, c := range doc.Certs {
			if c == nil || c.Key == "" {
				return nil, fmt.Errorf("saved certificate #%d has no key", i+1)
			}
			c.DNSNames = normNames(c.DNSNames)
		}
		return doc.Certs, nil
	case t[0] == '[':
		var probe []map[string]json.RawMessage
		if err := json.Unmarshal(t, &probe); err != nil {
			return nil, fmt.Errorf("decoding JSON array: %w", err)
		}
		if len(probe) == 0 {
			return nil, nil
		}
		if _, ok := probe[0]["name_value"]; ok {
			return ParseCrtSh(t, source)
		}
		_, dn := probe[0]["dns_names"]
		_, tbs := probe[0]["tbs_sha256"]
		if dn || tbs {
			certs, _, err := ParseCertSpotter(t, source)
			return certs, err
		}
		return nil, errors.New("unrecognised JSON array (expected crt.sh or Cert Spotter output)")
	}
	return nil, errors.New("unrecognised input (expected JSON from crt.sh, Cert Spotter or --save, or PEM certificates)")
}

func parsePEM(b []byte, source string) ([]*Cert, error) {
	var out []*Cert
	for n := 1; ; n++ {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("PEM block %d: %w", n, err)
		}
		if c.IsCA {
			continue
		}
		out = append(out, FromX509(c, fmt.Sprintf("%s#%d", source, n)))
	}
	if len(out) == 0 {
		return nil, errors.New("no end-entity certificate found in PEM input")
	}
	return out, nil
}
