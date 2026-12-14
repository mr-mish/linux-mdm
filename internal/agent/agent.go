package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/mr-mish/linux-mdm/internal/pki"
	"github.com/mr-mish/linux-mdm/internal/protocol"
	"github.com/mr-mish/linux-mdm/internal/signing"
)

// ErrRevoked is returned by Run when the server says the device is revoked.
var ErrRevoked = errors.New("device has been revoked by the server")

// Agent maintains the connection to the server.
type Agent struct {
	ID   *Identity
	Info func() protocol.DeviceInfo
	Log  *slog.Logger
	// Connected, if set, is called after each successful handshake.
	Connected  func(protocol.Welcome)
	MaxBackoff time.Duration
	// Engine, if set, receives bundles and supplies status reports.
	Engine *Engine
	// Dir is the state directory. Remote actions need it.
	Dir string
	// Lock locks every desktop session (remote "lock" action).
	Lock func(context.Context) error
	// Control serves the local control socket (`mdm-agent policy`).
	Control bool
	// Updater installs agent packages (remote "update_agent" action).
	Updater *Updater
	// Lost enforces Lost mode (remote "lost_mode" action).
	Lost *LostMode

	idMu sync.RWMutex // guards ID.TLSCert and ID.PQCA, replaced by re-enrollment
}

func (a *Agent) tlsConfig() (*tls.Config, error) {
	u, err := url.Parse(a.ID.GatewayURL)
	if err != nil {
		return nil, err
	}
	a.idMu.RLock()
	defer a.idMu.RUnlock()
	pool := x509.NewCertPool()
	pool.AddCert(a.ID.CA)
	cfg := pki.ClientTLS(pool)
	if a.ID.PQCA != nil {
		// Ask for the server's ML-DSA-87 chain; a server that does not
		// know the protocol answers with its ECDSA chain, also trusted.
		pool.AddCert(a.ID.PQCA)
		cfg.NextProtos = []string{pki.ALPNPostQuantum, "http/1.1"}
	}
	cfg.ServerName = u.Hostname()
	cfg.Certificates = []tls.Certificate{a.ID.TLSCert}
	return cfg, nil
}

// wsTransport is the HTTP transport for the WebSocket. net/http drops a
// TLS config's ALPN list on upgrade requests, so it dials TLS itself to keep
// offering pki.ALPNPostQuantum. Behind an HTTPS proxy net/http dials and the
// server falls back to its ECDSA chain, which the agent also trusts.
func wsTransport(cfg *tls.Config) *http.Transport {
	d := &tls.Dialer{Config: cfg}
	return &http.Transport{TLSClientConfig: cfg, Proxy: http.ProxyFromEnvironment, DialTLSContext: d.DialContext}
}

// Run connects and stays connected until ctx is cancelled, reconnecting
// with exponential backoff and jitter.
func (a *Agent) Run(ctx context.Context) error {
	if a.Log == nil {
		a.Log = slog.Default()
	}
	if a.MaxBackoff == 0 {
		a.MaxBackoff = time.Minute
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if a.Lost != nil {
		go a.Lost.Run(ctx)
	}
	if a.Engine != nil {
		go a.Engine.Run(ctx)
		if a.Control {
			go func() {
				if err := a.Engine.ServeControl(ctx); err != nil {
					a.Log.Error("control socket", "err", err)
				}
			}()
		}
	}
	backoff := time.Second
	for {
		connected, err := a.session(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(err, ErrRevoked) || errors.Is(err, ErrRetired) {
			return err
		}
		if errors.Is(err, errReconnect) {
			a.Log.Info("reconnecting", "reason", err)
			backoff = time.Second
			continue
		}
		if connected {
			backoff = time.Second
		}
		wait := backoff/2 + rand.N(backoff/2+1)
		a.Log.Warn("disconnected from server, retrying", "err", err, "in", wait.Round(time.Millisecond))
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
		backoff = min(backoff*2, a.MaxBackoff)
	}
}

// session runs one connection. It reports whether the handshake succeeded.
func (a *Agent) session(ctx context.Context) (bool, error) {
	tlsCfg, err := a.tlsConfig()
	if err != nil {
		return false, err
	}
	dialCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	ws, resp, err := websocket.Dial(dialCtx, a.ID.GatewayURL, &websocket.DialOptions{
		HTTPClient: &http.Client{Transport: wsTransport(tlsCfg)},
	})
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusForbidden {
			var pe protocol.Error
			_ = json.NewDecoder(resp.Body).Decode(&pe)
			if pe.Code == "revoked" || pe.Code == "unknown_device" || pe.Code == "stale_certificate" {
				return false, fmt.Errorf("%w (%s)", ErrRevoked, pe.Code)
			}
		}
		return false, err
	}
	defer ws.CloseNow()
	ws.SetReadLimit(1 << 20)

	info := a.Info()
	info.PQRootKeyID = a.pqRootKeyID()
	if resp != nil && resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		info.ServerCertAlgorithm = pki.KeyAlgorithm(resp.TLS.PeerCertificates[0])
	}
	hello, _ := protocol.NewEnvelope(protocol.TypeHello, protocol.Hello{
		ProtocolVersion: protocol.Version,
		Device:          info,
		Capabilities:    a.capabilities(),
	})
	if err := wsjson.Write(ctx, ws, hello); err != nil {
		return false, err
	}
	hsCtx, hsCancel := context.WithTimeout(ctx, 15*time.Second)
	var env protocol.Envelope
	err = wsjson.Read(hsCtx, ws, &env)
	hsCancel()
	if err != nil {
		return false, fmt.Errorf("handshake: %w", err)
	}
	if env.Type != protocol.TypeWelcome {
		return false, fmt.Errorf("handshake: unexpected %q: %s", env.Type, env.Payload)
	}
	var w protocol.Welcome
	_ = json.Unmarshal(env.Payload, &w)
	a.Log.Info("connected to server", "device", w.DeviceID, "gateway", a.ID.GatewayURL, "crypto", pki.FIPSState().String())
	if a.Connected != nil {
		a.Connected(w)
	}
	if w.PQCA && !a.hasPQCA() && a.Dir != "" {
		// The server has an ML-DSA-87 device CA: move to it, keeping
		// this enrollment. On failure, carry on with the current key.
		if err := a.renew(ctx, "", true); err != nil {
			a.Log.Warn("could not move to an ML-DSA-87 device certificate; will retry", "err", err)
		} else {
			a.Log.Info("moved to an ML-DSA-87 device certificate")
			return true, errReconnect
		}
	}

	if a.Engine != nil {
		a.Engine.Connected()
	}

	type inbound struct {
		env protocol.Envelope
		err error
	}
	in := make(chan inbound)
	sctx, cancel2 := context.WithCancel(ctx)
	defer cancel2()
	go func() {
		for {
			var env protocol.Envelope
			err := wsjson.Read(sctx, ws, &env)
			select {
			case in <- inbound{env, err}:
			case <-sctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()
	var ready <-chan struct{}
	if a.Engine != nil {
		ready = a.Engine.Ready()
	}
	// Report an agent update that finished (or failed) since last time,
	// and keep checking while one runs.
	if err := a.checkUpdate(ctx, ws); err != nil {
		return true, err
	}
	poll := 15 * time.Second
	if a.Updater != nil && a.Updater.Poll > 0 {
		poll = a.Updater.Poll
	}
	updateTick := time.NewTicker(poll)
	defer updateTick.Stop()
	for {
		select {
		case <-ctx.Done():
			return true, ctx.Err()
		case <-updateTick.C:
			if err := a.checkUpdate(ctx, ws); err != nil {
				return true, err
			}
		case <-ready:
			if rep := a.Engine.TakeReport(); rep != nil {
				env, _ := protocol.NewEnvelope(protocol.TypeStatus, rep)
				wctx, wc := context.WithTimeout(ctx, 15*time.Second)
				err := wsjson.Write(wctx, ws, env)
				wc()
				if err != nil {
					// Resend everything once reconnected.
					a.Engine.Requeue(rep)
					a.Engine.Connected()
					return true, err
				}
			}
		case m := <-in:
			if m.err != nil {
				if websocket.CloseStatus(m.err) == websocket.StatusPolicyViolation {
					return true, fmt.Errorf("server closed connection: %w", m.err)
				}
				return true, m.err
			}
			if err := a.handle(ctx, ws, m.env); err != nil {
				return true, err
			}
		}
	}
}

// handle processes one message. A non-nil error ends the session.
func (a *Agent) handle(ctx context.Context, ws *websocket.Conn, in protocol.Envelope) error {
	switch in.Type {
	case protocol.TypeBundle:
		if a.Engine == nil {
			return nil
		}
		if err := a.Engine.Accept(in.Payload); err != nil {
			a.Log.Error("rejected bundle from server; keeping last good state", "err", err)
			return nil
		}
		a.Log.Info("accepted new bundle")
	case protocol.TypeCommand:
		return a.handleCommand(ctx, ws, in.Payload)
	case protocol.TypeError:
		var pe protocol.Error
		_ = json.Unmarshal(in.Payload, &pe)
		a.Log.Error("server error", "code", pe.Code, "message", pe.Message)
	default:
		a.Log.Debug("ignoring message", "type", in.Type)
	}
	return nil
}

// send writes one message to the server.
func send(ctx context.Context, ws *websocket.Conn, typ string, v any) error {
	env, err := protocol.NewEnvelope(typ, v)
	if err != nil {
		return err
	}
	wctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	return wsjson.Write(wctx, ws, env)
}

func (a *Agent) capabilities() []string {
	caps := []string{}
	if a.Engine != nil {
		for d := range a.Engine.Plugins {
			caps = append(caps, d)
		}
		slices.Sort(caps)
	}
	return caps
}

// pqRootKeyID returns the key ID of the pinned ML-DSA-87 root, or "".
func (a *Agent) pqRootKeyID() string {
	if a.Engine != nil && a.Engine.Verifier != nil {
		if pub := a.Engine.Verifier.PQRootKey(); pub != nil {
			return signing.PQKeyID(pub)
		}
		return ""
	}
	return a.ID.PQRootKeyID()
}
