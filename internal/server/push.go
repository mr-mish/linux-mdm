package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/coder/websocket/wsjson"

	"github.com/mr-mish/linux-mdm/internal/declaration"
	"github.com/mr-mish/linux-mdm/internal/protocol"
	"github.com/mr-mish/linux-mdm/internal/store"
)

// buildBundle assembles and signs everything that applies to a device. It
// returns the envelope and a digest of the declaration set, used to skip
// pushing an unchanged bundle.
func (s *Server) buildBundle(ctx context.Context, tenantID, deviceID string) (*protocol.Envelope, string, error) {
	decls, offers, err := s.deviceDeclarations(ctx, tenantID, deviceID)
	if err != nil {
		return nil, "", err
	}
	decls, _ = resolveDomainConflicts(decls)
	pols, err := s.policyDeclarations(ctx, deviceID)
	if err != nil {
		return nil, "", err
	}
	for _, d := range pols {
		decls = append(decls, store.AssignedDeclaration{Declaration: d, Enforcement: store.EnforceRemediate})
	}
	b := protocol.Bundle{
		Manifest:    declaration.Manifest{TenantID: tenantID, DeviceID: deviceID, IssuedAt: time.Now().Unix(), Declarations: []declaration.Ref{}},
		Items:       []protocol.BundleItem{},
		SelfService: offers,
	}
	h := sha256.New()
	for _, d := range decls {
		b.Manifest.Declarations = append(b.Manifest.Declarations, declaration.Ref{Identifier: d.Identifier, Type: d.Type, Version: d.Version, ServerToken: d.ServerToken})
		b.Items = append(b.Items, protocol.BundleItem{Declaration: d.Declaration, Enforcement: d.Enforcement})
		fmt.Fprintf(h, "%s|%s|%s\n", d.Identifier, d.ServerToken, d.Enforcement)
	}
	for _, o := range offers {
		fmt.Fprintf(h, "self-service|%s|%v|%s|%s|%s|%s\n", o.Profile, o.Installed, o.Name, o.Description, o.Category, o.Button)
	}
	payload, err := json.Marshal(b)
	if err != nil {
		return nil, "", err
	}
	env, err := protocol.NewEnvelope(protocol.TypeBundle, s.cfg.Signer.Sign(payload))
	if err != nil {
		return nil, "", err
	}
	return env, hex.EncodeToString(h.Sum(nil)), nil
}

// pushBundle sends the device its current bundle unless it already has it.
func (s *Server) pushBundle(ctx context.Context, c *deviceConn, force bool) {
	env, digest, err := s.buildBundle(ctx, c.tenantID, c.deviceID)
	if err != nil {
		s.log.Error("build bundle", "device", c.deviceID, "err", err)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !force && digest == c.lastDigest {
		return
	}
	wctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := wsjson.Write(wctx, c.ws, env); err != nil {
		s.log.Warn("push bundle", "device", c.deviceID, "err", err)
		return
	}
	c.lastDigest = digest
	s.log.Info("pushed bundle", "device", c.deviceID, "declarations", len(decodeCount(env)))
}

func decodeCount(env *protocol.Envelope) []struct{} {
	var se struct{ Payload []byte }
	var b struct{ Items []json.RawMessage }
	if json.Unmarshal(env.Payload, &se) == nil && json.Unmarshal(se.Payload, &b) == nil {
		return make([]struct{}, len(b.Items))
	}
	return nil
}

// onChange pushes fresh bundles to this node's devices for a tenant.
func (s *Server) onChange(tenantID string) {
	for _, c := range s.hub.snapshot() {
		if tenantID == AllTenants || c.tenantID == tenantID {
			go s.pushBundle(context.Background(), c, false)
		}
	}
}

// handleStatus stores a device's status report.
func (s *Server) handleStatus(ctx context.Context, deviceID string, raw json.RawMessage) {
	var r protocol.StatusReport
	if err := json.Unmarshal(raw, &r); err != nil {
		s.log.Warn("bad status report", "device", deviceID, "err", err)
		return
	}
	// Items first, so anyone who sees a new declaration state also sees
	// the inventory reported with it.
	if len(r.Items) > 0 {
		items := make([]store.StatusItem, 0, len(r.Items))
		for k, v := range r.Items {
			items = append(items, store.StatusItem{Key: k, Value: v})
		}
		if err := s.cfg.Store.PutStatusItems(ctx, deviceID, items); err != nil {
			s.log.Error("store status items", "device", deviceID, "err", err)
		}
	}
	if len(r.Items) > 0 || len(r.Declarations) > 0 {
		// Inventory or compliance changed: smart groups may move.
		s.refreshGroups(ctx, deviceID)
	}
	if len(r.SelfService) > 0 {
		s.handleSelfService(ctx, deviceID, r.SelfService)
	}
	if len(r.PolicyRuns) > 0 {
		s.storePolicyRuns(ctx, deviceID, r.PolicyRuns)
	}
	if len(r.Declarations) > 0 {
		st := make([]store.DeclarationStatus, 0, len(r.Declarations))
		for _, d := range r.Declarations {
			st = append(st, store.DeclarationStatus{Identifier: d.Identifier, Version: d.Version, State: d.State, Reason: d.Reason})
		}
		if err := s.cfg.Store.PutDeclarationStatus(ctx, deviceID, st); err != nil {
			s.log.Error("store declaration status", "device", deviceID, "err", err)
		}
	}
	s.log.Debug("status report", "device", deviceID, "declarations", len(r.Declarations), "items", len(r.Items), "policy_runs", len(r.PolicyRuns), "full", r.Full)
}
