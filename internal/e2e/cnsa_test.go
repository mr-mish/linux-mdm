package e2e

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mr-mish/linux-mdm/internal/agent"
	"github.com/mr-mish/linux-mdm/internal/pki"
	"github.com/mr-mish/linux-mdm/internal/protocol"
	"github.com/mr-mish/linux-mdm/internal/server"
)

func (e *env) setCrypto(t *testing.T, profile string) int {
	t.Helper()
	return e.admin(t, "PUT", "/v1/admin/settings/crypto", server.CryptoSettings{Profile: profile}, nil)
}

// The cnsa2 profile needs a server that can meet it.
func TestCNSA2NeedsAReadyServer(t *testing.T) {
	e := newEnv(t) // no ML-DSA-87 CA, no ML-DSA-87 root
	if code := e.setCrypto(t, server.CryptoCNSA2); code != http.StatusConflict {
		t.Fatalf("cnsa2 on a classical server: %d", code)
	}
	if code := e.setCrypto(t, "fips-ish"); code != http.StatusBadRequest {
		t.Fatalf("unknown profile: %d", code)
	}
	var sv server.SecurityView
	e.admin(t, "GET", "/v1/admin/security", nil, &sv)
	if sv.Profile != server.CryptoCompatible || sv.Server.PQCA || sv.Server.PQSigning || len(sv.Server.Missing) < 2 {
		t.Fatalf("security view: %+v", sv.Server)
	}
}

// Under cnsa2 only devices that meet CNSA 2.0 stay connected. A device
// that only lacks its ML-DSA-87 certificate re-keys and is let in.
func TestCNSA2RefusesClassicalDevices(t *testing.T) {
	if !pki.FIPSState().Validated() {
		t.Skip("needs a FIPS 140-3 build (GOFIPS140=v1.26.0)")
	}
	sh := newShared(t)
	sh.addPQ(t)
	var err error
	if sh.pqca, err = pki.NewPQCA("test PQ CA", time.Hour); err != nil {
		t.Fatal(err)
	}
	e := sh.node(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	good := startDevice(t, ctx, e, e, "good")
	waitCrypto(t, e, good.id, "ML-DSA-87", "ML-DSA-87")

	// A device whose agent runs without FIPS mode.
	dir := t.TempDir()
	enr, err := agent.Enroll(ctx, e.token(t), dir, info("nofips", "fedora", "amd64")())
	if err != nil {
		t.Fatal(err)
	}
	id, _ := agent.LoadIdentity(dir)
	noFIPS := func() protocol.DeviceInfo {
		i := info("nofips", "fedora", "amd64")()
		i.FIPSMode = false
		return i
	}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	bad := &agent.Agent{ID: id, Info: noFIPS, Log: quiet, Dir: dir, MaxBackoff: 200 * time.Millisecond}
	badCtx, stopBad := context.WithCancel(ctx)
	badDone := make(chan struct{})
	go func() { bad.Run(badCtx); close(badDone) }()
	t.Cleanup(func() { stopBad(); <-badDone })
	waitCrypto(t, e, enr.DeviceID, "ML-DSA-87", "ML-DSA-87")
	e.waitOnline(t, enr.DeviceID, true)

	var sv server.SecurityView
	e.admin(t, "GET", "/v1/admin/security", nil, &sv)
	if sv.Total != 2 || sv.Compliant != 1 || len(sv.Server.Missing) != 0 {
		t.Fatalf("security view: total %d compliant %d missing %v", sv.Total, sv.Compliant, sv.Server.Missing)
	}
	if sv.Devices[0].ID != enr.DeviceID || !slices.Contains(sv.Devices[0].Gaps, "agent not in FIPS 140-3 mode") {
		t.Fatalf("first device %s gaps %v", sv.Devices[0].ID, sv.Devices[0].Gaps)
	}

	// The setting is per server database; don't leave it on for later tests.
	t.Cleanup(func() { e.setCrypto(t, server.CryptoCompatible) })
	if code := e.setCrypto(t, server.CryptoCNSA2); code != http.StatusOK {
		t.Fatalf("set cnsa2: %d", code)
	}
	e.waitOnline(t, enr.DeviceID, false)
	time.Sleep(500 * time.Millisecond) // it keeps retrying and is refused each time
	e.waitOnline(t, enr.DeviceID, false)
	e.waitOnline(t, good.id, true)
	e.putProfile(t, "baseline", "remediate", "on")
	e.assign(t, "baseline", "all")
	e.waitState(t, good.id, protocol.StateApplied, 1)

	// A device enrolled from a string without the ML-DSA-87 pin gets an
	// ECDSA certificate, is refused, re-keys and is let in.
	ei, _ := protocol.ParseEnrollment(e.token(t))
	ei.PQCAFingerprint = ""
	dir2 := t.TempDir()
	enr2, err := agent.Enroll(ctx, ei.Encode(), dir2, info("rekey", "ubuntu", "amd64")())
	if err != nil {
		t.Fatal(err)
	}
	if id2, _ := agent.LoadIdentity(dir2); pki.KeyAlgorithm(id2.TLSCert.Leaf) != "ECDSA P-256" {
		t.Fatal("expected a classical certificate")
	}
	late := runDevice(t, ctx, dir2, enr2.DeviceID, e, "rekey")
	waitCrypto(t, e, late.id, "ML-DSA-87", "ML-DSA-87")
	e.waitOnline(t, late.id, true)
	e.waitState(t, late.id, protocol.StateApplied, 1)

	// Back to compatible: the non-FIPS device returns.
	if code := e.setCrypto(t, server.CryptoCompatible); code != http.StatusOK {
		t.Fatalf("set compatible: %d", code)
	}
	e.waitOnline(t, enr.DeviceID, true)
	var cs server.CryptoSettings
	if e.admin(t, "GET", "/v1/admin/settings/crypto", nil, &cs); cs.Profile != server.CryptoCompatible {
		t.Fatalf("profile %q", cs.Profile)
	}
	if !strings.HasPrefix(sv.Server.PQCAFingerprint, pki.Fingerprint384(sh.pqca.Cert)[:8]) {
		t.Fatal("security view shows another ML-DSA-87 CA")
	}
}
