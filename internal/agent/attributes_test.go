package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/mr-mish/linux-mdm/internal/declaration"
	"github.com/mr-mish/linux-mdm/internal/protocol"
	"github.com/mr-mish/linux-mdm/internal/signing"
)

func attrBundle(t *testing.T, s *signing.Signer, version uint64, script string) json.RawMessage {
	p, _ := json.Marshal(protocol.AttributeScripts{Kind: protocol.KindExtensionAttributes, IntervalSeconds: 3600, Attributes: []protocol.AttributeScript{{Name: "team", DataType: "string", Script: script, TimeoutSeconds: 5}}})
	d := declaration.Declaration{Identifier: "com.linuxmdm.inventory.attributes", Type: declaration.TypeManagement, Version: version, Payload: p}
	d.ServerToken, _ = d.ComputeServerToken()
	b := protocol.Bundle{
		Manifest: declaration.Manifest{TenantID: "t1", DeviceID: "dev1", Declarations: []declaration.Ref{{Identifier: d.Identifier, Type: d.Type, Version: d.Version, ServerToken: d.ServerToken}}},
		Items:    []protocol.BundleItem{{Declaration: d, Enforcement: "report"}},
	}
	payload, _ := json.Marshal(b)
	raw, _ := json.Marshal(s.Sign(payload))
	return raw
}

func TestExtensionAttributesRunWhenDue(t *testing.T) {
	root, _ := signing.GenerateKey()
	s := signer(t, root)
	runs := 0
	e, err := NewEngine(&Engine{Dir: t.TempDir(), DeviceID: "dev1", Verifier: &signing.Verifier{RootPub: root.Public().(ed25519.PublicKey), TenantID: "t1"},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		RunScript: func(_ context.Context, script string, _ time.Duration) (string, error) {
			runs++
			return "noise\n<result> " + strings.TrimPrefix(script, "echo ") + " </result>\n", nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Accept(attrBundle(t, s, 1, "echo qa")); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	e.Reconcile(ctx)
	rep := e.TakeReport()
	if rep == nil || string(rep.Items["ea.team"]) != `"qa"` {
		t.Fatalf("first report: %+v", rep)
	}
	if len(rep.Declarations) != 1 || rep.Declarations[0].State != protocol.StateApplied {
		t.Fatalf("management declaration state: %+v", rep.Declarations)
	}
	e.Reconcile(ctx)
	if runs != 1 {
		t.Fatalf("script ran %d times before its interval", runs)
	}
	// A changed script runs at once.
	if err := e.Accept(attrBundle(t, s, 2, "echo dev")); err != nil {
		t.Fatal(err)
	}
	e.Reconcile(ctx)
	rep = e.TakeReport()
	if runs != 2 || rep == nil || string(rep.Items["ea.team"]) != `"dev"` {
		t.Fatalf("after change: runs=%d report=%+v", runs, rep)
	}
}

func TestRunScript(t *testing.T) {
	run := RunScript(t.TempDir())
	ctx := context.Background()
	out, err := run(ctx, "#!/bin/sh\necho '<result>42</result>'\n", 5*time.Second)
	if err != nil || attributeValue(out) != "42" {
		t.Fatalf("shebang script: %q %v", out, err)
	}
	out, err = run(ctx, "echo plain $1", 5*time.Second)
	if err != nil || attributeValue(out) != "plain" {
		t.Fatalf("plain script: %q %v", out, err)
	}
	if _, err := run(ctx, "exit 3", 5*time.Second); err == nil || !strings.Contains(err.Error(), "exit status 3") {
		t.Fatalf("exit code: %v", err)
	}
	start := time.Now()
	if _, err := run(ctx, "sleep 10", 200*time.Millisecond); err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("timeout: %v after %s", err, time.Since(start))
	}
}
