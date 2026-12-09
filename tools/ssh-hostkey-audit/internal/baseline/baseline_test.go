package baseline

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSaveLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "b.json")
	if _, err := Load(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing file: %v", err)
	}
	f, err := LoadOrNew(path)
	if err != nil || len(f.Hosts) != 0 {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 9, 12, 0, 0, 5, time.UTC)
	f.Set("h:22", []Key{{Type: "ssh-rsa", Key: "B"}, {Type: "ssh-ed25519", Key: "A"}}, now)
	if err := f.Save(path); err != nil {
		t.Fatal(err)
	}
	g, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	h := g.Hosts["h:22"]
	if h == nil || len(h.Keys) != 2 || h.Keys[0].Type != "ssh-ed25519" || !h.LastSeen.Equal(now.Truncate(time.Second)) {
		t.Fatalf("%+v", h)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v", st.Mode())
	}
	if m, _ := filepath.Glob(filepath.Join(dir, ".baseline-*")); len(m) != 0 {
		t.Fatalf("temporary files left: %v", m)
	}
	for name, content := range map[string]string{
		"garbage":  "{",
		"version":  `{"version": 2, "hosts": {}}`,
		"nil host": `{"version": 1, "hosts": {"h:22": null}}`,
	} {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte(content), 0o644)
		if _, err := Load(p); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if err := f.Save(filepath.Join(dir, "nope", "b.json")); err == nil {
		t.Fatal("save into a missing directory succeeded")
	}
}
