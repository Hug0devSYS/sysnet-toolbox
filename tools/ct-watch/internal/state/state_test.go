package state

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Hug0devSYS/sysnet-toolbox/tools/ct-watch/internal/ct"
)

func TestLifecycle(t *testing.T) {
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "state.json")
	s, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	a := &ct.Cert{Key: "serial:A", NotAfter: now.Add(24 * time.Hour)}
	b := &ct.Cert{Key: "serial:B", NotAfter: now.Add(48 * time.Hour)}
	if !s.FirstRun() || s.IsNew(a) || s.Known("example.com") {
		t.Fatal("first run must be a baseline")
	}
	s.Record([]*ct.Cert{a}, []string{"example.com"}, now, 30*24*time.Hour)
	if err := s.Save(path); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(path)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
	s2, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if s2.FirstRun() || s2.IsNew(a) || !s2.IsNew(b) || !s2.Known("example.com") || s2.Known("example.org") {
		t.Fatal("second run state")
	}
	if !s2.FirstSeen(a).Equal(now) {
		t.Fatal(s2.FirstSeen(a))
	}
	// Expired for more than the retention: forgotten.
	later := now.Add(40 * 24 * time.Hour)
	s2.Record([]*ct.Cert{b}, []string{"example.org"}, later, 30*24*time.Hour)
	if _, ok := s2.Seen["serial:A"]; ok {
		t.Fatal("expired entry kept")
	}
	if len(s2.Domains) != 2 {
		t.Fatal(s2.Domains)
	}
	os.WriteFile(path, []byte("{"), 0o600)
	if _, err := Load(path); err == nil {
		t.Fatal("corrupt state accepted")
	}
	os.WriteFile(path, []byte(`{"ct_watch_state":2}`), 0o600)
	if _, err := Load(path); err == nil {
		t.Fatal("future format accepted")
	}
}
