package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/mr-mish/linux-mdm/internal/declaration"
	"github.com/mr-mish/linux-mdm/internal/protocol"
)

const maxScriptOutput = 64 << 10

// attributeRetry is how soon a script that failed runs again.
const attributeRetry = time.Minute

// ScriptRunner runs a script and returns its standard output.
type ScriptRunner func(ctx context.Context, script string, timeout time.Duration) (string, error)

type attrResult struct {
	hash  string
	at    time.Time
	value string
}

var resultRE = regexp.MustCompile(`(?s)<result>(.*?)</result>`)

// attributeValue extracts the value from a script's output: the text in
// <result></result> tags if present (as Jamf Pro scripts print it),
// otherwise the whole output, trimmed.
func attributeValue(out string) string {
	if m := resultRE.FindStringSubmatch(out); m != nil {
		return strings.TrimSpace(m[1])
	}
	return strings.TrimSpace(out)
}

// attributeItems runs extension attribute scripts that are due and
// returns every known attribute value as status items. A script runs when
// it is new or changed, and then once per interval.
func (e *Engine) attributeItems(ctx context.Context, items []protocol.BundleItem) map[string]any {
	var spec *protocol.AttributeScripts
	for _, it := range items {
		if it.Type != declaration.TypeManagement {
			continue
		}
		var p protocol.AttributeScripts
		if json.Unmarshal(it.Payload, &p) == nil && p.Kind == protocol.KindExtensionAttributes {
			spec = &p
			break
		}
	}
	if spec == nil {
		e.attrs = nil
		return nil
	}
	interval := time.Duration(spec.IntervalSeconds) * time.Second
	if interval <= 0 {
		interval = time.Hour
	}
	if e.attrs == nil || e.rerunAttrs.Swap(false) {
		e.attrs = map[string]attrResult{}
	}
	out := map[string]any{}
	keep := map[string]bool{}
	for _, a := range spec.Attributes {
		keep[a.Name] = true
		sum := sha256.Sum256([]byte(a.Script))
		hash := hex.EncodeToString(sum[:])
		prev, ok := e.attrs[a.Name]
		if !ok || prev.hash != hash || time.Since(prev.at) >= interval {
			timeout := time.Duration(a.TimeoutSeconds) * time.Second
			if timeout <= 0 {
				timeout = 30 * time.Second
			}
			stdout, err := e.RunScript(ctx, a.Script, timeout)
			at := time.Now()
			if err != nil {
				e.Log.Warn("extension attribute script failed", "attribute", a.Name, "err", err)
				// Try again soon rather than a whole interval later.
				if retry := at.Add(attributeRetry - interval); retry.Before(at) {
					at = retry
				}
			}
			prev = attrResult{hash: hash, at: at, value: attributeValue(stdout)}
			e.attrs[a.Name] = prev
		}
		out["ea."+a.Name] = prev.value
	}
	for n := range e.attrs {
		if !keep[n] {
			delete(e.attrs, n)
		}
	}
	return out
}

// RunScript is the default ScriptRunner. It writes the script to a
// private temporary file and runs it as root: with its #! interpreter if
// it has one, otherwise with /bin/sh. The script was delivered in a signed
// bundle.
func RunScript(dir string) ScriptRunner {
	return func(ctx context.Context, script string, timeout time.Duration) (string, error) {
		return execScript(ctx, dir, script, nil, timeout, false)
	}
}

// execScript runs script with args and returns its standard output, or
// its standard output and error together when combined is set. A non-zero
// exit is returned as an error naming the status.
func execScript(ctx context.Context, dir, script string, args []string, timeout time.Duration, combined bool) (string, error) {
	sdir := filepath.Join(dir, "scripts")
	if err := os.MkdirAll(sdir, 0o700); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(sdir, "run-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	if _, err := f.WriteString(script); err != nil {
		f.Close()
		return "", err
	}
	f.Close()
	if err := os.Chmod(f.Name(), 0o700); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// The file is never executed itself: Linux refuses to exec a file
	// that another process still has open for writing ("text file
	// busy"), which happens when a concurrent fork inherits the
	// descriptor. The #! line is read here and its interpreter run with
	// the file as an argument, as the kernel would.
	name, iargs := interpreter(script)
	cmd := exec.CommandContext(ctx, name, append(append(iargs, f.Name()), args...)...)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8", "HOME=/root"}
	var out limitedBuffer
	cmd.Stdout = &out
	if combined {
		cmd.Stderr = &out
	}
	cmd.WaitDelay = time.Second
	err = cmd.Run()
	if ctx.Err() != nil {
		return out.String(), fmt.Errorf("timed out after %s", timeout)
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return out.String(), fmt.Errorf("exit status %d", ee.ExitCode())
	}
	return out.String(), err
}

// interpreter returns the program and arguments that run a script: its #!
// line if it has one (with at most one argument, as on Linux), otherwise
// /bin/sh.
func interpreter(script string) (string, []string) {
	if !strings.HasPrefix(script, "#!") {
		return "/bin/sh", nil
	}
	line, _, _ := strings.Cut(script[2:], "\n")
	line = strings.TrimSpace(line)
	name, arg, _ := strings.Cut(line, " ")
	if name == "" {
		return "/bin/sh", nil
	}
	if arg = strings.TrimSpace(arg); arg != "" {
		return name, []string{arg}
	}
	return name, nil
}

// limitedBuffer keeps the first maxScriptOutput bytes.
type limitedBuffer struct{ bytes.Buffer }

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if room := maxScriptOutput - b.Len(); room > 0 {
		if len(p) > room {
			b.Buffer.Write(p[:room])
		} else {
			b.Buffer.Write(p)
		}
	}
	return len(p), nil
}
