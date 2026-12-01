package agent

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/mr-mish/linux-mdm/internal/declaration"
	"github.com/mr-mish/linux-mdm/internal/protocol"
	"github.com/mr-mish/linux-mdm/internal/signing"
)

func signer(t *testing.T, root ed25519.PrivateKey) *signing.Signer {
	sk, _ := signing.GenerateKey()
	cert, _ := signing.IssueCert(root, "t1", sk.Public().(ed25519.PublicKey), time.Now().Add(-time.Minute), time.Now().Add(time.Hour))
	return &signing.Signer{Key: sk, Cert: cert}
}

func bundle(t *testing.T, s *signing.Signer, device string, version uint64, value string) json.RawMessage {
	d := declaration.Declaration{Identifier: "com.x.v", Type: declaration.TypeConfiguration, Version: version, Payload: json.RawMessage(`{"domain":"test.value","settings":{"value":"` + value + `"}}`)}
	d.ServerToken, _ = d.ComputeServerToken()
	b := protocol.Bundle{
		Manifest: declaration.Manifest{TenantID: "t1", DeviceID: device, Declarations: []declaration.Ref{{Identifier: d.Identifier, Type: d.Type, Version: d.Version, ServerToken: d.ServerToken}}},
		Items:    []protocol.BundleItem{{Declaration: d, Enforcement: "remediate"}},
	}
	payload, _ := json.Marshal(b)
	raw, _ := json.Marshal(s.Sign(payload))
	return raw
}

func engine(t *testing.T, dir string, root ed25519.PrivateKey) *Engine {
	e, err := NewEngine(&Engine{Dir: dir, DeviceID: "dev1", Verifier: &signing.Verifier{RootPub: root.Public().(ed25519.PublicKey), TenantID: "t1"}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestAcceptRejectsUntrustedAndRollback(t *testing.T) {
	root, _ := signing.GenerateKey()
	other, _ := signing.GenerateKey()
	s := signer(t, root)
	dir := t.TempDir()
	e := engine(t, dir, root)

	if err := e.Accept(bundle(t, signer(t, other), "dev1", 1, "a")); err == nil {
		t.Fatal("accepted bundle from another root")
	}
	if err := e.Accept(bundle(t, s, "dev2", 1, "a")); err == nil {
		t.Fatal("accepted bundle for another device")
	}
	if err := e.Accept(bundle(t, s, "dev1", 2, "a")); err != nil {
		t.Fatal(err)
	}
	if err := e.Accept(bundle(t, s, "dev1", 1, "old")); !errors.Is(err, declaration.ErrRollback) {
		t.Fatalf("rollback: %v", err)
	}

	// Tampered content no longer matches the signed manifest's server token.
	var env signing.Envelope
	json.Unmarshal(bundle(t, s, "dev1", 3, "a"), &env)
	var b protocol.Bundle
	json.Unmarshal(env.Payload, &b)
	b.Items[0].Payload = json.RawMessage(`{"domain":"test.value","settings":{"value":"evil"}}`)
	env.Payload, _ = json.Marshal(b)
	raw, _ := json.Marshal(env)
	if err := e.Accept(raw); err == nil {
		t.Fatal("accepted tampered bundle")
	}

	// State survives a restart, including the rollback floor.
	e2 := engine(t, dir, root)
	if c := e2.Current(); c == nil || c.Items[0].Version != 2 {
		t.Fatalf("stored bundle not loaded: %+v", c)
	}
	if err := e2.Accept(bundle(t, s, "dev1", 1, "old")); !errors.Is(err, declaration.ErrRollback) {
		t.Fatalf("rollback after restart: %v", err)
	}
}
