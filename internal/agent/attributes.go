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
	if e.attrs == nil {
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
			if err != nil {
				e.Log.Warn("extension attribute script failed", "attribute", a.Name, "err", err)
			}
			prev = attrResult{hash: hash, at: time.Now(), value: attributeValue(stdout)}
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
		sdir := filepath.Join(dir, "scripts")
		if err := os.MkdirAll(sdir, 0o700); err != nil {
			return "", err
		}
		f, err := os.CreateTemp(sdir, "ea-*")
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
		var cmd *exec.Cmd
		if strings.HasPrefix(script, "#!") {
			cmd = exec.CommandContext(ctx, f.Name())
		} else {
			cmd = exec.CommandContext(ctx, "/bin/sh", f.Name())
		}
		cmd.Dir = "/"
		cmd.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8", "HOME=/root"}
		var stdout limitedBuffer
		cmd.Stdout = &stdout
		cmd.WaitDelay = time.Second
		err = cmd.Run()
		if ctx.Err() != nil {
			return stdout.String(), fmt.Errorf("timed out after %s", timeout)
		}
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return stdout.String(), fmt.Errorf("exit status %d", ee.ExitCode())
		}
		return stdout.String(), err
	}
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
