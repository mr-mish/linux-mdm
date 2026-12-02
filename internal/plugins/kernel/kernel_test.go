package kernel

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mr-mish/linux-mdm/internal/plugin"
	"github.com/mr-mish/linux-mdm/internal/sys"
)

var ctx = context.Background()

func setProc(t *testing.T, f *sys.Fake, vals map[string]string) {
	for k, v := range vals {
		p := f.Path(procPath(k))
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(v+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestApplyWritesConfigAndRunningValues(t *testing.T) {
	f := sys.NewFake(t)
	setProc(t, f, map[string]string{"kernel.dmesg_restrict": "0", "fs.suid_dumpable": "2", "vm.swappiness": "60", "net.ipv4.tcp_rmem": "4096\t131072\t6291456"})
	p := New(f)
	s := json.RawMessage(`{"restrict_kernel_logs": true, "disable_core_dumps": true, "restrict_ptrace": true, "custom": {"vm.swappiness": 10, "net.ipv4.tcp_rmem": "4096 131072 6291456"}}`)
	if r := p.Check(ctx, s); r.State != plugin.Drifted {
		t.Fatalf("check: %+v", r)
	}
	r := p.Apply(ctx, s)
	if r.State != plugin.OK || !strings.Contains(r.Reason, "kernel.yama.ptrace_scope") {
		t.Fatalf("apply: %+v", r)
	}
	if v, _ := p.live("vm.swappiness"); v != "10" {
		t.Errorf("swappiness = %s", v)
	}
	conf, _ := os.ReadFile(f.Path(confPath))
	if !strings.Contains(string(conf), "kernel.dmesg_restrict = 1\n") || !strings.Contains(string(conf), "vm.swappiness = 10\n") {
		t.Errorf("conf:\n%s", conf)
	}
	if b, _ := os.ReadFile(f.Path(limitsPath)); string(b) != limits {
		t.Errorf("limits: %q", b)
	}
	// Someone changes a value at runtime: drift.
	setProc(t, f, map[string]string{"kernel.dmesg_restrict": "0"})
	if r := p.Check(ctx, s); r.State != plugin.Drifted || !strings.Contains(r.Reason, "dmesg_restrict") {
		t.Fatalf("after tamper: %+v", r)
	}
	if r := p.Remove(ctx); r.State != plugin.OK {
		t.Fatal(r)
	}
}

func TestCustomConflictsWithToggle(t *testing.T) {
	if err := Validate(json.RawMessage(`{"restrict_kernel_logs": true, "custom": {"kernel.dmesg_restrict": "0"}}`)); err == nil {
		t.Fatal("conflict accepted")
	}
	if err := Validate(json.RawMessage(`{"custom": {"bad key": "1"}}`)); err == nil {
		t.Fatal("bad key accepted")
	}
}
