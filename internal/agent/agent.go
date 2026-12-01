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
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/mr-mish/linux-mdm/internal/protocol"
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
}

func (a *Agent) tlsConfig() (*tls.Config, error) {
	u, err := url.Parse(a.ID.GatewayURL)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(a.ID.CA)
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		RootCAs:      pool,
		ServerName:   u.Hostname(),
		Certificates: []tls.Certificate{a.ID.TLSCert},
	}, nil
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
	backoff := time.Second
	for {
		connected, err := a.session(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(err, ErrRevoked) {
			return err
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
		HTTPClient: &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg, Proxy: http.ProxyFromEnvironment}},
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

	hello, _ := protocol.NewEnvelope(protocol.TypeHello, protocol.Hello{
		ProtocolVersion: protocol.Version,
		Device:          a.Info(),
		Capabilities:    []string{},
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
	a.Log.Info("connected to server", "device", w.DeviceID, "gateway", a.ID.GatewayURL)
	if a.Connected != nil {
		a.Connected(w)
	}

	for {
		var in protocol.Envelope
		if err := wsjson.Read(ctx, ws, &in); err != nil {
			if websocket.CloseStatus(err) == websocket.StatusPolicyViolation {
				return true, fmt.Errorf("server closed connection: %w", err)
			}
			return true, err
		}
		switch in.Type {
		case protocol.TypeError:
			var pe protocol.Error
			_ = json.Unmarshal(in.Payload, &pe)
			a.Log.Error("server error", "code", pe.Code, "message", pe.Message)
		default:
			a.Log.Debug("ignoring message", "type", in.Type)
		}
	}
}
