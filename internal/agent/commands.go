package agent

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/mr-mish/linux-mdm/internal/pki"
	"github.com/mr-mish/linux-mdm/internal/protocol"
	"github.com/mr-mish/linux-mdm/internal/signing"
	"github.com/mr-mish/linux-mdm/internal/sys"
)

// ErrRetired is returned by Run after the device was retired: managed
// configuration is removed and the enrollment is gone.
var ErrRetired = errors.New("device was retired by the server; enrollment removed")

// errReconnect ends a session so the agent reconnects straight away, e.g.
// with a new certificate.
var errReconnect = errors.New("reconnect with new identity")

const fileCommands = "commands.json"

// Command outcomes, matching the server's command states.
const (
	cmdSucceeded = "succeeded"
	cmdFailed    = "failed"
)

// LockSessions locks every logind session on the host.
func LockSessions(h sys.Host) func(context.Context) error {
	return func(ctx context.Context) error {
		if !h.Has("loginctl") {
			return errors.New("loginctl is not available")
		}
		_, err := h.Run(ctx, nil, "loginctl", "lock-sessions")
		return err
	}
}

// done returns the results of commands already run, keyed by ID.
func (a *Agent) done() map[string]protocol.CommandResult {
	m := map[string]protocol.CommandResult{}
	_ = signing.ReadJSON(filepath.Join(a.Dir, fileCommands), &m)
	return m
}

func (a *Agent) recordDone(r protocol.CommandResult) {
	m := a.done()
	m[r.ID] = r
	if err := signing.WriteJSON(filepath.Join(a.Dir, fileCommands), m, 0o600); err != nil {
		a.Log.Error("record command result", "command", r.ID, "err", err)
	}
}

// handleCommand verifies and runs a signed remote action. Each command ID
// runs at most once; a repeat gets the stored result again, in case the
// first reply was lost.
func (a *Agent) handleCommand(ctx context.Context, ws *websocket.Conn, raw json.RawMessage) error {
	var env signing.Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		a.Log.Error("rejected command: bad envelope", "err", err)
		return nil
	}
	var v *signing.Verifier
	var err error
	if a.Engine != nil && a.Engine.Verifier != nil {
		v = a.Engine.Verifier
	} else if v, err = a.ID.Verifier(a.Dir); err != nil {
		a.Log.Error("rejected command", "err", err)
		return nil
	}
	payload, err := v.Open(&env)
	if err != nil {
		a.Log.Error("rejected unsigned or invalid command", "err", err)
		return nil
	}
	var c protocol.Command
	if err := json.Unmarshal(payload, &c); err != nil || c.ID == "" {
		a.Log.Error("rejected command: bad payload", "err", err)
		return nil
	}
	if c.DeviceID != a.ID.DeviceID || c.TenantID != a.ID.TenantID {
		a.Log.Error("rejected command for another device", "device", c.DeviceID, "tenant", c.TenantID)
		return nil
	}
	if prev, ok := a.done()[c.ID]; ok {
		a.Log.Debug("command already run; resending result", "command", c.ID)
		return send(ctx, ws, protocol.TypeCommandResult, prev)
	}
	a.Log.Info("running remote action", "command", c.ID, "action", c.Action)

	switch c.Action {
	case protocol.ActionUpdateAgent:
		return a.startUpdate(ctx, ws, c)

	case "lock":
		res := protocol.CommandResult{ID: c.ID, State: cmdSucceeded, Detail: "all sessions locked"}
		lock := a.Lock
		if lock == nil {
			lock = func(context.Context) error { return errors.New("lock is not supported by this agent") }
		}
		if err := lock(ctx); err != nil {
			res.State, res.Detail = cmdFailed, err.Error()
		}
		a.recordDone(res)
		return send(ctx, ws, protocol.TypeCommandResult, res)

	case "reenroll":
		if err := a.renew(ctx, c.ID, a.hasPQCA()); err != nil {
			a.Log.Error("re-enrollment failed; keeping current identity", "err", err)
			res := protocol.CommandResult{ID: c.ID, State: cmdFailed, Detail: err.Error()}
			a.recordDone(res)
			return send(ctx, ws, protocol.TypeCommandResult, res)
		}
		a.recordDone(protocol.CommandResult{ID: c.ID, State: cmdSucceeded})
		a.Log.Info("re-enrolled with a new device certificate")
		return errReconnect

	case protocol.ActionLostMode, protocol.ActionClearLostMode:
		res := protocol.CommandResult{ID: c.ID, State: cmdSucceeded}
		switch {
		case a.Lost == nil:
			res.State, res.Detail = cmdFailed, "Lost mode is not supported by this agent"
		case c.Action == protocol.ActionLostMode:
			res.Detail = "Lost mode on: sessions locked, new logins refused"
			if err := a.Lost.Enable(ctx, c.LostMessage, c.LostPhone); err != nil {
				res.State, res.Detail = cmdFailed, err.Error()
			}
		default:
			res.Detail = "Lost mode off"
			if err := a.Lost.Disable(); err != nil {
				res.State, res.Detail = cmdFailed, err.Error()
			}
		}
		a.recordDone(res)
		return send(ctx, ws, protocol.TypeCommandResult, res)

	case "retire":
		var failed []string
		if a.Engine != nil {
			failed = a.Engine.Retire(ctx)
		}
		if a.Lost != nil {
			if err := a.Lost.Disable(); err != nil {
				failed = append(failed, "lost mode: "+err.Error())
			}
		}
		res := protocol.CommandResult{ID: c.ID, State: cmdSucceeded, Detail: "managed configuration removed"}
		if len(failed) > 0 {
			// Still retire: the admin asked for the device to leave, and the
			// detail says what was left behind.
			res.Detail = "left behind: " + strings.Join(failed, "; ")
		}
		if err := send(ctx, ws, protocol.TypeCommandResult, res); err != nil {
			a.recordDone(res)
			return err
		}
		if err := a.forget(); err != nil {
			a.Log.Error("remove enrollment", "err", err)
		}
		return ErrRetired

	default:
		res := protocol.CommandResult{ID: c.ID, State: cmdFailed, Detail: "unknown action " + c.Action}
		a.recordDone(res)
		return send(ctx, ws, protocol.TypeCommandResult, res)
	}
}

// hasPQCA reports whether the device trusts an ML-DSA-87 device CA.
func (a *Agent) hasPQCA() bool {
	a.idMu.RLock()
	defer a.idMu.RUnlock()
	return a.ID.PQCA != nil
}

// renew gets a certificate for a new key over the current mTLS identity
// and switches to it. The old key keeps working until the server answers.
// With pq the key is ML-DSA-87; without a command ID that asks the server
// to move the device to its ML-DSA-87 CA.
func (a *Agent) renew(ctx context.Context, commandID string, pq bool) error {
	key, err := pki.NewDeviceKey(pq)
	if err != nil {
		return err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: a.ID.DeviceID}}, key)
	if err != nil {
		return err
	}
	tlsCfg, err := a.tlsConfig()
	if err != nil {
		return err
	}
	body, _ := json.Marshal(protocol.RenewRequest{CommandID: commandID, CSR: csr, PQ: pq && commandID == ""})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(a.ID.ServerURL, "/")+"/v1/renew", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	c := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsCfg, Proxy: http.ProxyFromEnvironment}}
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("contact server: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		var pe protocol.Error
		_ = json.NewDecoder(resp.Body).Decode(&pe)
		return fmt.Errorf("renew rejected (%s): %s", resp.Status, pe.Message)
	}
	var rr protocol.RenewResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&rr); err != nil {
		return fmt.Errorf("decode renew response: %w", err)
	}
	cert, err := pki.ParseCertPEM(rr.Certificate)
	if err != nil {
		return err
	}
	// The issuing CA: the ECDSA one, the ML-DSA-87 one we already trust,
	// or a new ML-DSA-87 one sent over this mTLS connection, which the
	// pinned ECDSA CA authenticated.
	issuer := a.ID.CA
	var newPQCA *x509.Certificate
	switch {
	case len(rr.PQCA) > 0:
		if newPQCA, err = pki.ParseCertPEM(rr.PQCA); err != nil {
			return fmt.Errorf("ML-DSA-87 CA: %w", err)
		}
		if _, ok := newPQCA.PublicKey.(*mldsa.PublicKey); !ok || !newPQCA.IsCA {
			return errors.New("the server sent an ML-DSA-87 CA that is not one")
		}
		if old := a.pqCA(); old != nil && !old.Equal(newPQCA) {
			return errors.New("the server sent a different ML-DSA-87 CA from the one this device trusts")
		}
		issuer = newPQCA
	case pq && commandID == "":
		return errors.New("the server did not issue an ML-DSA-87 certificate")
	}
	pool := x509.NewCertPool()
	pool.AddCert(issuer)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return fmt.Errorf("new certificate does not verify: %w", err)
	}
	if cert.Subject.CommonName != a.ID.DeviceID {
		return fmt.Errorf("new certificate is for %q", cert.Subject.CommonName)
	}
	keyPEM, err := pki.EncodeKeyPEM(key)
	if err != nil {
		return err
	}
	pair, err := tls.X509KeyPair(rr.Certificate, keyPEM)
	if err != nil {
		return err
	}
	// The server has already switched to the new certificate, so the files
	// are written straight away. The CA first, so the new chain is always
	// trusted; then the key: a crash in between leaves a mismatched pair
	// that LoadIdentity reports, never a silent old key.
	if newPQCA != nil {
		if err := sys.WriteFileAtomic(filepath.Join(a.Dir, filePQCA), rr.PQCA, 0o644); err != nil {
			return err
		}
	}
	if err := sys.WriteFileAtomic(filepath.Join(a.Dir, fileKey), keyPEM, 0o600); err != nil {
		return err
	}
	if err := sys.WriteFileAtomic(filepath.Join(a.Dir, fileCert), rr.Certificate, 0o644); err != nil {
		return err
	}
	a.idMu.Lock()
	a.ID.TLSCert = pair
	if newPQCA != nil {
		a.ID.PQCA = newPQCA
	}
	a.idMu.Unlock()
	return nil
}

func (a *Agent) pqCA() *x509.Certificate {
	a.idMu.RLock()
	defer a.idMu.RUnlock()
	return a.ID.PQCA
}

// forget removes the enrollment and everything the agent stored. The
// systemd unit only starts when enrollment.json exists, so it stays down.
func (a *Agent) forget() error {
	if a.Dir == "" {
		return errors.New("no state directory")
	}
	// enrollment.json first: its absence marks the device as not enrolled.
	var errs []error
	a.clearUpdate()
	for _, f := range []string{fileState, fileKey, fileCert, fileCA, filePQCA, fileBundle, fileSeen, fileCommands} {
		if err := os.Remove(filepath.Join(a.Dir, f)); err != nil && !os.IsNotExist(err) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
