package sys

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// Fake is a scripted Host for tests. Handlers are matched on the command
// line prefix ("ufw status"); the longest matching prefix wins.
type Fake struct {
	Root     string
	Commands map[string]bool // available commands
	mu       sync.Mutex
	handlers map[string]func(args []string) (string, error)
	Calls    []string
}

// NewFake returns a Fake rooted at a temp dir.
func NewFake(t testing.TB, commands ...string) *Fake {
	f := &Fake{Root: t.TempDir(), Commands: map[string]bool{}, handlers: map[string]func([]string) (string, error){}}
	for _, c := range commands {
		f.Commands[c] = true
	}
	return f
}

// On registers a handler for commands starting with prefix.
func (f *Fake) On(prefix string, h func(args []string) (string, error)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.handlers[prefix] = h
}

// Fail returns an ExitError for use in handlers.
func Fail(code int, out string) error { return &ExitError{Cmd: "fake", Code: code, Output: out} }

func (f *Fake) Run(_ context.Context, _ []string, name string, args ...string) (string, error) {
	line := strings.TrimSpace(name + " " + strings.Join(args, " "))
	f.mu.Lock()
	f.Calls = append(f.Calls, line)
	var best string
	for p := range f.handlers {
		if (line == p || strings.HasPrefix(line, p+" ")) && len(p) > len(best) {
			best = p
		}
	}
	h := f.handlers[best]
	f.mu.Unlock()
	if !f.Commands[name] {
		return "", fmt.Errorf("%s: command not found", name)
	}
	if h == nil {
		return "", nil
	}
	return h(args)
}

func (f *Fake) Has(name string) bool { return f.Commands[name] }
func (f *Fake) Path(p string) string { return filepath.Join(f.Root, p) }

// Ran reports whether a command line starting with prefix was run.
func (f *Fake) Ran(prefix string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.Calls {
		if c == prefix || strings.HasPrefix(c, prefix+" ") {
			return true
		}
	}
	return false
}

// Count returns how many command lines started with prefix.
func (f *Fake) Count(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.Calls {
		if c == prefix || strings.HasPrefix(c, prefix+" ") {
			n++
		}
	}
	return n
}
