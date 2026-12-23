package prev

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func gitRepo(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	for _, args := range [][]string{{"init", "-q"}, {"config", "user.email", "t@example.com"}, {"config", "user.name", "t"}, {"config", "commit.gpgsign", "false"}} {
		if out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	return dir
}

func commit(t *testing.T, dir, file, content string) {
	t.Helper()
	p := filepath.Join(dir, file)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"add", file}, {"commit", "-q", "-m", "x"}} {
		if out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
}

func TestGitFS(t *testing.T) {
	dir := gitRepo(t)
	commit(t, dir, "zones/example.com.zone", "old\n")
	if err := os.WriteFile(filepath.Join(dir, "zones/example.com.zone"), []byte("new\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "zones/new.zone"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "zones/example.com.zone")
	fs, err := NewFS(context.Background(), file, "HEAD", nil, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	b, err := fs.ReadFile(file)
	if err != nil || string(b) != "old\n" {
		t.Fatalf("ReadFile = %q, %v", b, err)
	}
	if _, err := fs.ReadFile(filepath.Join(dir, "zones/new.zone")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("untracked file: %v", err)
	}
	if _, err := fs.ReadFile(filepath.Join(os.TempDir(), "elsewhere.zone")); err == nil || !strings.Contains(err.Error(), "outside the repository") {
		t.Fatalf("outside repo: %v", err)
	}
	if _, err := NewFS(context.Background(), file, "no-such-rev", nil, 5*time.Second); err == nil || !strings.Contains(err.Error(), "unknown git revision") {
		t.Fatalf("bad revision: %v", err)
	}
	if _, err := NewFS(context.Background(), file, "--output=/tmp/x", nil, 0); err == nil {
		t.Fatal("option-like revision accepted")
	}
	if _, err := NewFS(context.Background(), filepath.Join(t.TempDir(), "z"), "HEAD", nil, 0); err == nil || !strings.Contains(err.Error(), "not in a git work tree") {
		t.Fatalf("outside work tree: %v", err)
	}
}

func TestFakeRunnerErrors(t *testing.T) {
	var calls [][]string
	run := func(ctx context.Context, args ...string) ([]byte, error) {
		calls = append(calls, args)
		switch args[2] {
		case "rev-parse":
			if args[3] == "--show-toplevel" {
				return []byte("/repo\n"), nil
			}
			return []byte("abc\n"), nil
		case "show":
			return nil, &GitError{Msg: "fatal: path 'x' does not exist in 'HEAD'"}
		}
		return nil, errors.New("unexpected")
	}
	fs, err := NewFS(context.Background(), "/repo/x", "HEAD", run, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	fs.Top = "/repo"
	if _, err := fs.ReadFile("/repo/x"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("err = %v", err)
	}
	last := calls[len(calls)-1]
	if strings.Join(last, " ") != "-C /repo show HEAD:x" {
		t.Fatalf("git call = %v", last)
	}
}
