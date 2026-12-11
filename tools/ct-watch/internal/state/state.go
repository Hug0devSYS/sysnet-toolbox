// Package state remembers the certificates already seen by previous runs,
// so that a scheduled ct-watch reports each new issuance once.
package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/ct-watch/internal/ct"
)

// Format is the state file format version.
const Format = 1

// Entry is one certificate already seen.
type Entry struct {
	FirstSeen time.Time `json:"first_seen"`
	NotAfter  time.Time `json:"not_after"`
}

// State is the content of the state file.
type State struct {
	Format  int              `json:"ct_watch_state"`
	Updated time.Time        `json:"updated"`
	Domains []string         `json:"domains"`
	Seen    map[string]Entry `json:"seen"`

	// existed is false when the file did not exist (first run).
	existed bool
}

// Load reads the state file; a missing file is an empty first-run state.
func Load(path string) (*State, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return &State{Format: Format, Seen: map[string]Entry{}}, nil
	}
	if err != nil {
		return nil, err
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("%s: %w (delete it to start a new baseline)", path, err)
	}
	if s.Format != Format {
		return nil, fmt.Errorf("%s: unsupported state format %d", path, s.Format)
	}
	if s.Seen == nil {
		s.Seen = map[string]Entry{}
	}
	s.existed = true
	return &s, nil
}

// FirstRun reports whether there was no previous state.
func (s *State) FirstRun() bool { return !s.existed }

// Known reports whether domain was already watched by a previous run.
func (s *State) Known(domain string) bool {
	if !s.existed {
		return false
	}
	for _, d := range s.Domains {
		if d == domain {
			return true
		}
	}
	return false
}

// IsNew reports whether c was not seen by previous runs. On a first run
// nothing is new (the run is a baseline).
func (s *State) IsNew(c *ct.Cert) bool {
	if !s.existed {
		return false
	}
	_, ok := s.Seen[c.Key]
	return !ok
}

// FirstSeen returns when c was first seen (zero when never).
func (s *State) FirstSeen(c *ct.Cert) time.Time { return s.Seen[c.Key].FirstSeen }

// Record marks certs as seen, forgets entries expired for more than
// retention, and sets the watched domains.
func (s *State) Record(certs []*ct.Cert, domains []string, now time.Time, retention time.Duration) {
	for _, c := range certs {
		if e, ok := s.Seen[c.Key]; ok {
			e.NotAfter = c.NotAfter
			s.Seen[c.Key] = e
			continue
		}
		s.Seen[c.Key] = Entry{FirstSeen: now.UTC(), NotAfter: c.NotAfter}
	}
	for k, e := range s.Seen {
		if now.Sub(e.NotAfter) > retention {
			delete(s.Seen, k)
		}
	}
	ds := map[string]bool{}
	for _, d := range append(append([]string(nil), s.Domains...), domains...) {
		ds[d] = true
	}
	s.Domains = s.Domains[:0]
	for d := range ds {
		s.Domains = append(s.Domains, d)
	}
	sort.Strings(s.Domains)
	s.Updated = now.UTC()
}

// Save writes the state atomically (mode 0600).
func (s *State) Save(path string) error {
	s.Format = Format
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return ct.WriteFileAtomic(path, append(b, '\n'), 0o600)
}
