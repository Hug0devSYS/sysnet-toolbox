// Package baseline stores the host keys seen for each target so that later
// runs can report key changes (drift) independently of known_hosts.
package baseline

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// FormatVersion is the current file format.
const FormatVersion = 1

// Key is one recorded plain host key.
type Key struct {
	Type        string `json:"type"`
	Fingerprint string `json:"fingerprint"`
	// Key is the base64 plain key blob (as in known_hosts).
	Key string `json:"key"`
}

// Host is the set of keys recorded for one target.
type Host struct {
	Keys     []Key     `json:"keys"`
	LastSeen time.Time `json:"last_seen"`
}

// File is a baseline file.
type File struct {
	Version int              `json:"version"`
	Updated time.Time        `json:"updated"`
	Hosts   map[string]*Host `json:"hosts"`
}

// New returns an empty baseline.
func New() *File { return &File{Version: FormatVersion, Hosts: map[string]*Host{}} }

// Load reads a baseline. A missing file is reported with fs.ErrNotExist.
func Load(path string) (*File, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	f := New()
	if err := json.Unmarshal(b, f); err != nil {
		return nil, fmt.Errorf("%s: invalid baseline: %w", path, err)
	}
	if f.Version != FormatVersion {
		return nil, fmt.Errorf("%s: unsupported baseline version %d", path, f.Version)
	}
	if f.Hosts == nil {
		f.Hosts = map[string]*Host{}
	}
	for name, h := range f.Hosts {
		if h == nil {
			return nil, fmt.Errorf("%s: host %q has no data", path, name)
		}
	}
	return f, nil
}

// LoadOrNew loads a baseline or returns an empty one if the file does not
// exist.
func LoadOrNew(path string) (*File, error) {
	f, err := Load(path)
	if errors.Is(err, fs.ErrNotExist) {
		return New(), nil
	}
	return f, err
}

// Set records the keys of a target (sorted by type for stable diffs).
func (f *File) Set(target string, keys []Key, now time.Time) {
	keys = append([]Key(nil), keys...)
	sort.Slice(keys, func(i, j int) bool { return keys[i].Type < keys[j].Type })
	f.Hosts[target] = &Host{Keys: keys, LastSeen: now.UTC().Truncate(time.Second)}
	f.Updated = now.UTC().Truncate(time.Second)
}

// Save writes the baseline atomically (temporary file + rename).
func (f *File) Save(path string) error {
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	tmp, err := os.CreateTemp(filepath.Dir(path), ".baseline-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}
