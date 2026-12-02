// Package sys abstracts the host system (commands and files) so payload
// plugins can be tested against fakes.
package sys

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

// Host is the system a plugin acts on.
type Host interface {
	// Run executes a command and returns its combined output.
	Run(ctx context.Context, env []string, name string, args ...string) (string, error)
	// Has reports whether a command is available.
	Has(name string) bool
	// Path maps an absolute system path to where it lives for this host
	// (identity on a real host, a temp dir in tests).
	Path(p string) string
}

// ExitError is returned by Run when a command exits non-zero.
type ExitError struct {
	Cmd    string
	Code   int
	Output string
}

func (e *ExitError) Error() string {
	out := strings.TrimSpace(e.Output)
	if len(out) > 300 {
		out = out[:300] + "..."
	}
	return fmt.Sprintf("%s exited %d: %s", e.Cmd, e.Code, out)
}

// Real is the actual machine.
type Real struct{}

var searchPath = []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}

func (Real) lookup(name string) (string, bool) {
	if p, err := exec.LookPath(name); err == nil {
		return p, true
	}
	// systemd services may run with a minimal PATH.
	for _, d := range searchPath {
		p := filepath.Join(d, name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			return p, true
		}
	}
	return "", false
}

func (r Real) Run(ctx context.Context, env []string, name string, args ...string) (string, error) {
	p, ok := r.lookup(name)
	if !ok {
		return "", fmt.Errorf("%s: command not found", name)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, p, args...)
	cmd.Env = append(append(os.Environ(), "LC_ALL=C", "LANG=C"), env...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return out.String(), &ExitError{Cmd: name + " " + strings.Join(args, " "), Code: ee.ExitCode(), Output: out.String()}
	}
	return out.String(), err
}

func (r Real) Has(name string) bool { _, ok := r.lookup(name); return ok }
func (Real) Path(p string) string   { return p }

// ExitCode returns the exit code from a Run error, or -1.
func ExitCode(err error) int {
	var ee *ExitError
	if errors.As(err, &ee) {
		return ee.Code
	}
	return -1
}

// WriteFileAtomic writes data to path via a temp file and rename.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".linux-mdm-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// ReadFileOr returns the file's content, or "" and false if it doesn't exist.
func ReadFileOr(path string) (string, bool, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	return string(b), err == nil, err
}

// SystemdRunning reports whether systemd is the running init system, as
// sd_booted(3) checks. Containers often have systemctl but no systemd.
func SystemdRunning(h Host) bool {
	st, err := os.Stat(h.Path("/run/systemd/system"))
	return err == nil && st.IsDir()
}
