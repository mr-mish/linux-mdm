package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/mr-mish/linux-mdm/internal/pki"
	"github.com/mr-mish/linux-mdm/internal/protocol"
	"github.com/mr-mish/linux-mdm/internal/store"
)

// hub tracks the devices connected to this gateway node.
type hub struct {
	mu    sync.Mutex
	conns map[string]*deviceConn
}

type deviceConn struct {
	ws       *websocket.Conn
	cancel   context.CancelFunc
	tenantID string
	deviceID string

	mu         sync.Mutex // serializes writes
	lastDigest string
}

func (h *hub) snapshot() []*deviceConn {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]*deviceConn, 0, len(h.conns))
	for _, c := range h.conns {
		out = append(out, c)
	}
	return out
}

func newHub() *hub { return &hub{conns: map[string]*deviceConn{}} }

func (h *hub) add(id string, c *deviceConn) {
	h.mu.Lock()
	old := h.conns[id]
	h.conns[id] = c
	h.mu.Unlock()
	if old != nil {
		// A device reconnected; drop the stale connection.
		old.ws.Close(websocket.StatusPolicyViolation, "replaced by newer connection")
		old.cancel()
	}
}

func (h *hub) remove(id string, c *deviceConn) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.conns[id] == c {
		delete(h.conns, id)
	}
}

func (h *hub) get(id string) *deviceConn {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.conns[id]
}

func (h *hub) online(id string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	_, ok := h.conns[id]
	return ok
}

func (h *hub) disconnect(id string) {
	h.mu.Lock()
	c := h.conns[id]
	delete(h.conns, id)
	h.mu.Unlock()
	if c != nil {
		c.ws.Close(websocket.StatusPolicyViolation, "device revoked")
		c.cancel()
	}
}

// drop closes c if it is still the device's current connection, so a
// newer connection made in the meantime survives.
func (h *hub) drop(id string, c *deviceConn, reason string) {
	if c == nil {
		return
	}
	h.mu.Lock()
	if h.conns[id] == c {
		delete(h.conns, id)
	}
	h.mu.Unlock()
	c.ws.Close(websocket.StatusPolicyViolation, reason)
	c.cancel()
}

func (h *hub) closeAll() {
	h.mu.Lock()
	conns := h.conns
	h.conns = map[string]*deviceConn{}
	h.mu.Unlock()
	for _, c := range conns {
		c.ws.Close(websocket.StatusGoingAway, "server shutting down")
		c.cancel()
	}
}

// authDevice checks the client certificate on a device request and
// returns the device, or writes an error response and returns nil.
func (s *Server) authDevice(w http.ResponseWriter, r *http.Request) *store.Device {
	cert, ok := deviceFromTLS(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "client_cert_required", "a device certificate is required")
		return nil
	}
	d, err := s.cfg.Store.GetDevice(r.Context(), cert.Subject.CommonName)
	switch {
	case err != nil:
		writeErr(w, http.StatusForbidden, "unknown_device", "device not enrolled")
		return nil
	case d.RevokedAt != nil:
		writeErr(w, http.StatusForbidden, "revoked", "device has been revoked")
		return nil
	case d.CertSerial != cert.SerialNumber.Text(16):
		writeErr(w, http.StatusForbidden, "stale_certificate", "certificate has been superseded")
		return nil
	}
	return d
}

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	d := s.authDevice(w, r)
	if d == nil {
		return
	}
	deviceID := d.ID

	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	ws.SetReadLimit(1 << 20)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	conn := &deviceConn{ws: ws, cancel: cancel, tenantID: d.TenantID, deviceID: deviceID}
	log := s.log.With("device", deviceID)

	// First message must be Hello.
	helloCtx, helloCancel := context.WithTimeout(ctx, 15*time.Second)
	var env protocol.Envelope
	err = wsjson.Read(helloCtx, ws, &env)
	helloCancel()
	if err != nil || env.Type != protocol.TypeHello {
		ws.Close(websocket.StatusPolicyViolation, "expected hello")
		return
	}
	var hello protocol.Hello
	if err := json.Unmarshal(env.Payload, &hello); err != nil || hello.ProtocolVersion != protocol.Version {
		s.sendError(ctx, ws, "unsupported_protocol", "unsupported protocol version")
		ws.Close(websocket.StatusPolicyViolation, "unsupported protocol version")
		return
	}
	d.Hostname, d.OSID, d.OSVersion, d.OSPretty = hello.Device.Hostname, hello.Device.OSID, hello.Device.OSVersion, hello.Device.OSPretty
	d.Kernel, d.Arch, d.AgentVersion, d.MachineID = hello.Device.Kernel, hello.Device.Arch, hello.Device.AgentVersion, hello.Device.MachineID
	d.Serial = hello.Device.Serial
	d.Crypto = connCrypto(r.TLS, hello.Device)
	if err := s.cfg.Store.UpdateDeviceInfo(ctx, d); err != nil {
		log.Error("update device info", "err", err)
	}
	if s.cryptoProfile(ctx) == CryptoCNSA2 {
		if gaps := cnsaGaps(d.Crypto); len(gaps) > 0 {
			s.refuseCNSA2(ctx, ws, r, d, gaps)
			return
		}
	}
	s.touch(ctx, deviceID)
	s.refreshGroups(ctx, deviceID)

	welcome, _ := protocol.NewEnvelope(protocol.TypeWelcome, protocol.Welcome{
		DeviceID:          deviceID,
		HeartbeatSeconds:  int(s.cfg.Heartbeat / time.Second),
		ServerTimeUnixSec: time.Now().Unix(),
		PQCA:              s.cfg.PQCA != nil,
	})
	conn.mu.Lock()
	err = wsjson.Write(ctx, ws, welcome)
	conn.mu.Unlock()
	if err != nil {
		return
	}
	s.hub.add(deviceID, conn)
	defer s.hub.remove(deviceID, conn)
	log.Info("device connected", "hostname", d.Hostname, "os", d.OSPretty, "arch", d.Arch, "agent", d.AgentVersion)
	defer log.Info("device disconnected")
	s.pushBundle(ctx, conn, true)
	s.agentConnected(ctx, d)
	s.deliverCommands(ctx, conn)

	// Heartbeat: ping and record last-seen.
	go func() {
		t := time.NewTicker(s.cfg.Heartbeat)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				pctx, pc := context.WithTimeout(ctx, 10*time.Second)
				err := ws.Ping(pctx)
				pc()
				if err != nil {
					cancel()
					return
				}
				s.touch(ctx, deviceID)
			}
		}
	}()

	for {
		var in protocol.Envelope
		if err := wsjson.Read(ctx, ws, &in); err != nil {
			return
		}
		switch in.Type {
		case protocol.TypeStatus:
			s.handleStatus(ctx, deviceID, in.Payload)
		case protocol.TypeCommandResult:
			s.handleCommandResult(ctx, d, in.Payload)
		default:
			log.Debug("ignoring message", "type", in.Type)
		}
	}
}

func (s *Server) touch(ctx context.Context, id string) {
	if err := s.cfg.Store.TouchDevice(ctx, id, time.Now().UTC()); err != nil && err != store.ErrNotFound {
		s.log.Error("touch device", "device", id, "err", err)
	}
}

func (s *Server) sendError(ctx context.Context, ws *websocket.Conn, code, msg string) { // only before the conn is shared
	env, _ := protocol.NewEnvelope(protocol.TypeError, protocol.Error{Code: code, Message: msg})
	_ = wsjson.Write(ctx, ws, env)
}

// connCrypto describes how a device connection is secured.
func connCrypto(cs *tls.ConnectionState, info protocol.DeviceInfo) store.CryptoPosture {
	now := time.Now().UTC()
	p := store.CryptoPosture{FIPSMode: info.FIPSMode, FIPSModule: info.FIPSModule, PQRootKeyID: info.PQRootKeyID, ServerCertAlgorithm: info.ServerCertAlgorithm, SeenAt: &now}
	if cs == nil {
		return p
	}
	p.TLSVersion = tls.VersionName(cs.Version)
	p.TLSCipher = tls.CipherSuiteName(cs.CipherSuite)
	if cs.CurveID != 0 {
		p.TLSGroup = cs.CurveID.String()
		p.PostQuantum = pki.PostQuantum(cs.CurveID)
	}
	if len(cs.PeerCertificates) > 0 {
		p.CertAlgorithm = pki.KeyAlgorithm(cs.PeerCertificates[0])
	}
	return p
}
