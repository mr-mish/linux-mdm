package server

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/coder/websocket/wsjson"

	"github.com/mr-mish/linux-mdm/internal/pki"
	"github.com/mr-mish/linux-mdm/internal/protocol"
	"github.com/mr-mish/linux-mdm/internal/store"
	"github.com/mr-mish/linux-mdm/internal/version"
)

// ActionRequest is the body of POST /v1/admin/devices/{id}/actions.
type ActionRequest struct {
	Action string `json:"action"` // lock, reenroll, retire, update_agent, lost_mode, clear_lost_mode
	// Message and Phone are shown on screen in Lost mode; empty uses the
	// lifecycle settings' defaults.
	Message string `json:"message,omitempty"`
	Phone   string `json:"phone,omitempty"`
}

func (s *Server) handleCreateAction(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d, err := s.cfg.Store.GetDevice(ctx, r.PathValue("id"))
	if err != nil || d.TenantID != s.cfg.TenantID {
		writeErr(w, http.StatusNotFound, "not_found", "device not found")
		return
	}
	var req ActionRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	switch req.Action {
	case store.ActionLock, store.ActionReenroll, store.ActionRetire, store.ActionUpdateAgent, store.ActionLostMode, store.ActionClearLostMode:
	default:
		writeErr(w, http.StatusBadRequest, "bad_request", "action must be lock, reenroll, retire, update_agent, lost_mode or clear_lost_mode")
		return
	}
	if !d.Managed() {
		writeErr(w, http.StatusConflict, "revoked", "device is revoked, retired or replaced by a newer enrollment")
		return
	}
	if req.Action == store.ActionLostMode || req.Action == store.ActionClearLostMode {
		if len(req.Message) > 500 || len(req.Phone) > 64 {
			writeErr(w, http.StatusBadRequest, "bad_request", "message must be at most 500 characters and phone at most 64")
			return
		}
		if req.Action == store.ActionClearLostMode && d.LostAt == nil {
			writeErr(w, http.StatusConflict, "not_lost", "the device is not in Lost mode")
			return
		}
		c, err := s.setLostMode(ctx, d, req.Action == store.ActionLostMode, req.Message, req.Phone, actor(ctx))
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "internal", "could not queue action")
			return
		}
		writeJSON(w, http.StatusAccepted, c)
		return
	}
	var c *store.Command
	if req.Action == store.ActionUpdateAgent {
		rel := s.agentRelease()
		if rel.Version == "" {
			writeErr(w, http.StatusConflict, "no_packages", "this server has no agent packages to update to")
			return
		}
		if !version.Outdated(d.AgentVersion, rel.Version) {
			writeErr(w, http.StatusConflict, "up_to_date", "the agent already runs "+d.AgentVersion+", the newest version this server has")
			return
		}
		if !canSelfUpdate(d.AgentVersion) {
			writeErr(w, http.StatusConflict, "manual_update", "agent "+d.AgentVersion+" can't update itself (that needs "+firstSelfUpdate+" or later). Run the install command on the device once more; later versions update from here")
			return
		}
		if c, err = s.queueAgentUpdate(ctx, d, rel, actor(ctx), false); err != nil {
			writeErr(w, http.StatusInternalServerError, "internal", "could not queue action")
			return
		}
		if c == nil {
			writeErr(w, http.StatusConflict, "in_progress", "an update to "+rel.Version+" is already on its way to this device")
			return
		}
	} else {
		c = &store.Command{ID: "cmd_" + randomHex(10), TenantID: d.TenantID, DeviceID: d.ID, Action: req.Action}
		if err := s.cfg.Store.CreateCommand(ctx, c); err != nil {
			writeErr(w, http.StatusInternalServerError, "internal", "could not queue action")
			return
		}
		s.audit(ctx, actor(ctx), "device.action."+req.Action, d.ID, map[string]string{"command": c.ID})
	}
	if conn := s.hub.get(d.ID); conn != nil {
		s.sendCommand(context.Background(), conn, c)
		c, _ = s.cfg.Store.GetCommand(ctx, c.ID)
	}
	writeJSON(w, http.StatusAccepted, c)
}

func (s *Server) handleListCommands(w http.ResponseWriter, r *http.Request) {
	d, err := s.cfg.Store.GetDevice(r.Context(), r.PathValue("id"))
	if err != nil || d.TenantID != s.cfg.TenantID {
		writeErr(w, http.StatusNotFound, "not_found", "device not found")
		return
	}
	cs, err := s.cfg.Store.ListCommands(r.Context(), d.ID, false)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "list failed")
		return
	}
	if cs == nil {
		cs = []store.Command{}
	}
	writeJSON(w, http.StatusOK, cs)
}

// sendCommand signs and writes one command, then marks it sent.
func (s *Server) sendCommand(ctx context.Context, conn *deviceConn, c *store.Command) {
	pc := protocol.Command{ID: c.ID, TenantID: c.TenantID, DeviceID: c.DeviceID, Action: c.Action, IssuedAt: time.Now().Unix()}
	if c.Action == store.ActionUpdateAgent && !s.updatePayload(c, &pc) {
		_ = s.cfg.Store.UpdateCommand(ctx, c.ID, store.CmdCancelled, "the server no longer has agent "+c.Version)
		return
	}
	if c.Action == store.ActionLostMode {
		if d, err := s.cfg.Store.GetDevice(ctx, c.DeviceID); err == nil {
			pc.LostMessage, pc.LostPhone = d.LostMessage, d.LostPhone
		}
	}
	payload, _ := json.Marshal(pc)
	env, err := protocol.NewEnvelope(protocol.TypeCommand, s.cfg.Signer.Sign(payload))
	if err != nil {
		return
	}
	conn.mu.Lock()
	wctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	err = wsjson.Write(wctx, conn.ws, env)
	cancel()
	conn.mu.Unlock()
	if err != nil {
		s.log.Warn("send command", "device", c.DeviceID, "command", c.ID, "err", err)
		return
	}
	if c.State == store.CmdPending {
		_ = s.cfg.Store.UpdateCommand(ctx, c.ID, store.CmdSent, "")
	}
	s.log.Info("sent command", "device", c.DeviceID, "command", c.ID, "action", c.Action)
}

// deliverCommands sends every open command to a device that just
// connected. Commands already sent are sent again; the agent ignores IDs
// it has already run.
func (s *Server) deliverCommands(ctx context.Context, conn *deviceConn) {
	cs, err := s.cfg.Store.ListCommands(ctx, conn.deviceID, true)
	if err != nil {
		s.log.Error("list commands", "device", conn.deviceID, "err", err)
		return
	}
	for i := range cs {
		if s.expireUpdate(ctx, &cs[i]) {
			continue
		}
		s.sendCommand(ctx, conn, &cs[i])
	}
}

func (s *Server) handleCommandResult(ctx context.Context, d *store.Device, raw json.RawMessage) {
	var res protocol.CommandResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return
	}
	c, err := s.cfg.Store.GetCommand(ctx, res.ID)
	if err != nil || c.DeviceID != d.ID || !c.Open() {
		return
	}
	state := store.CmdFailed
	if res.State == store.CmdSucceeded {
		state = store.CmdSucceeded
	}
	// Re-enrollment only succeeds through /v1/renew; a result just records failure.
	if c.Action == store.ActionReenroll && state == store.CmdSucceeded {
		return
	}
	retired := c.Action == store.ActionRetire && state == store.CmdSucceeded
	if retired {
		// Before the command shows as done, so the device is never seen
		// as retired-but-active.
		if err := s.cfg.Store.RetireDevice(ctx, d.ID, time.Now()); err != nil {
			s.log.Error("retire device", "device", d.ID, "err", err)
		}
	}
	if err := s.cfg.Store.UpdateCommand(ctx, c.ID, state, res.Detail); err != nil {
		s.log.Error("update command", "command", c.ID, "err", err)
	}
	s.audit(ctx, "device:"+d.ID, "device.action."+c.Action+"."+state, d.ID, map[string]string{"command": c.ID, "detail": res.Detail})
	if retired {
		go s.hub.disconnect(d.ID)
		s.log.Info("device retired", "device", d.ID)
	}
}

// handleRenew issues a new device certificate for a pending re-enroll
// command, or (without a command) moves a device to the ML-DSA-87 CA. The
// old certificate stops working immediately.
func (s *Server) handleRenew(w http.ResponseWriter, r *http.Request) {
	d := s.authDevice(w, r)
	if d == nil {
		return
	}
	var req protocol.RenewRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	var c *store.Command
	if req.CommandID == "" && req.PQ {
		// Re-key to ML-DSA-87: only into the PQ CA, and only once.
		current, _ := deviceFromTLS(r)
		switch {
		case s.cfg.PQCA == nil:
			writeErr(w, http.StatusForbidden, "no_pq_ca", "this server has no ML-DSA-87 device CA")
			return
		case s.cfg.PQCA.Issued(current):
			writeErr(w, http.StatusConflict, "already_pq", "the device certificate is already ML-DSA-87")
			return
		case !pki.CSRPostQuantum(req.CSR):
			writeErr(w, http.StatusBadRequest, "bad_csr", "an ML-DSA-87 key is required")
			return
		}
	} else {
		var err error
		c, err = s.cfg.Store.GetCommand(r.Context(), req.CommandID)
		if err != nil || c.DeviceID != d.ID || c.Action != store.ActionReenroll || !c.Open() {
			writeErr(w, http.StatusForbidden, "no_reenroll", "no pending re-enroll command for this device")
			return
		}
	}
	cert, pqCA, err := s.signDevice(req.CSR, d.ID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_csr", err.Error())
		return
	}
	serial := cert.SerialNumber.Text(16)
	if err := s.cfg.Store.SetDeviceCert(r.Context(), d.ID, serial); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "could not store certificate")
		return
	}
	if c != nil {
		_ = s.cfg.Store.UpdateCommand(r.Context(), c.ID, store.CmdSucceeded, "new certificate "+serial)
		s.audit(r.Context(), "device:"+d.ID, "device.action.reenroll.succeeded", d.ID, map[string]string{"command": c.ID, "cert_serial": serial})
	} else {
		s.audit(r.Context(), "device:"+d.ID, "device.rekeyed", d.ID, map[string]string{"cert_serial": serial, "algorithm": pki.KeyAlgorithm(cert)})
		s.log.Info("device moved to an ML-DSA-87 certificate", "device", d.ID)
	}
	writeJSON(w, http.StatusOK, protocol.RenewResponse{Certificate: pki.EncodeCertPEM(cert), PQCA: pqCA})
	// Drop the connection made with the old certificate. The agent
	// normally reconnects with the new one first, which replaces it.
	old := s.hub.get(d.ID)
	go func() {
		time.Sleep(2 * time.Second)
		s.hub.drop(d.ID, old, "certificate superseded")
	}()
}
