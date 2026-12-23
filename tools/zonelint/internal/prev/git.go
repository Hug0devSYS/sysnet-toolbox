// Package prev reads the previous revision of a zone file from git, so that
// zonelint can check that the SOA serial was incremented.
package prev

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Runner runs git with arguments and returns its standard output. Tests
// replace it.
type Runner func(ctx context.Context, args ...string) ([]byte, error)

// ExecRunner runs the git binary found in PATH.
func ExecRunner(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	// Never prompt, never page, ignore the user's external diff tools.
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_PAGER=cat", "GIT_CONFIG_NOSYSTEM=1")
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, &GitError{Msg: msg}
	}
	return out.Bytes(), nil
}

// GitError is a failed git command.
type GitError struct{ Msg string }

func (e *GitError) Error() string { return "git: " + e.Msg }

// FS reads files as they were at a git revision. It implements zone.FS.
type FS struct {
	Rev     string
	Top     string // repository top level (symlinks resolved)
	Run     Runner
	Timeout time.Duration
}

// NewFS finds the repository that contains file and returns an FS for rev.
func NewFS(ctx context.Context, file, rev string, run Runner, timeout time.Duration) (*FS, error) {
	if run == nil {
		run = ExecRunner
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	if rev == "" || strings.HasPrefix(rev, "-") {
		return nil, fmt.Errorf("invalid git revision %q", rev)
	}
	dir, err := realDir(file)
	if err != nil {
		return nil, err
	}
	c, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := run(c, "-C", dir, "rev-parse", "--show-toplevel")
	if err != nil {
		return nil, fmt.Errorf("%s is not in a git work tree: %w", file, err)
	}
	top := strings.TrimSpace(string(out))
	if t, err := filepath.EvalSymlinks(top); err == nil {
		top = t
	}
	// Fail early on an unknown revision.
	c2, cancel2 := context.WithTimeout(ctx, timeout)
	defer cancel2()
	if _, err := run(c2, "-C", top, "rev-parse", "--verify", "--quiet", rev+"^{commit}"); err != nil {
		return nil, fmt.Errorf("unknown git revision %q", rev)
	}
	return &FS{Rev: rev, Top: top, Run: run, Timeout: timeout}, nil
}

func realDir(file string) (string, error) {
	abs, err := filepath.Abs(file)
	if err != nil {
		return "", err
	}
	dir := filepath.Dir(abs)
	if d, err := filepath.EvalSymlinks(dir); err == nil {
		dir = d
	}
	return dir, nil
}

// ReadFile returns the content of path at the revision. A file that did not
// exist at that revision gives an error wrapping os.ErrNotExist.
func (f *FS) ReadFile(path string) ([]byte, error) {
	dir, err := realDir(path)
	if err != nil {
		return nil, err
	}
	rel, err := filepath.Rel(f.Top, filepath.Join(dir, filepath.Base(path)))
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil, fmt.Errorf("%s is outside the repository %s", path, f.Top)
	}
	ctx, cancel := context.WithTimeout(context.Background(), f.Timeout)
	defer cancel()
	out, err := f.Run(ctx, "-C", f.Top, "show", f.Rev+":"+filepath.ToSlash(rel))
	if err != nil {
		var ge *GitError
		if errors.As(err, &ge) && (strings.Contains(ge.Msg, "does not exist") || strings.Contains(ge.Msg, "exists on disk, but not in")) {
			return nil, fmt.Errorf("%s not in %s: %w", rel, f.Rev, os.ErrNotExist)
		}
		return nil, err
	}
	return out, nil
}
