package server

import (
	"context"
	"slices"
	"sort"

	"github.com/mr-mish/linux-mdm/internal/protocol"
	"github.com/mr-mish/linux-mdm/internal/store"
)

// deviceDeclarations returns the declarations that apply to a device and
// the Self Service profiles offered to it. A Self Service profile's
// declarations apply only once the device's user installed it.
func (s *Server) deviceDeclarations(ctx context.Context, tenantID, deviceID string) ([]store.AssignedDeclaration, []protocol.SelfServiceProfile, error) {
	decls, err := s.cfg.Store.DeviceDeclarations(ctx, tenantID, deviceID)
	if err != nil {
		return nil, nil, err
	}
	offered, err := s.cfg.Store.SelfServiceProfiles(ctx, tenantID)
	if err != nil || len(offered) == 0 {
		return decls, nil, err
	}
	installed, err := s.cfg.Store.SelfServiceInstalls(ctx, tenantID, deviceID)
	if err != nil {
		return nil, nil, err
	}
	var offers []protocol.SelfServiceProfile
	seen := map[string]bool{}
	out := decls[:0:0]
	for _, d := range decls {
		ss, ok := offered[d.Profile]
		if !ok {
			out = append(out, d)
			continue
		}
		_, in := installed[d.Profile]
		if !seen[d.Profile] {
			seen[d.Profile] = true
			offers = append(offers, protocol.SelfServiceProfile{Profile: d.Profile, SelfService: ss, Installed: in})
		}
		if in {
			out = append(out, d)
		}
	}
	sort.Slice(offers, func(i, j int) bool { return offers[i].Profile < offers[j].Profile })
	return out, offers, nil
}

// handleSelfService records profile installs and removals a device's users
// asked for, for profiles offered to that device.
func (s *Server) handleSelfService(ctx context.Context, deviceID string, reqs []protocol.SelfServiceRequest) {
	_, offers, err := s.deviceDeclarations(ctx, s.cfg.TenantID, deviceID)
	if err != nil {
		s.log.Error("self service", "device", deviceID, "err", err)
		return
	}
	changed := false
	for _, r := range reqs {
		if !slices.ContainsFunc(offers, func(o protocol.SelfServiceProfile) bool { return o.Profile == r.Profile }) {
			s.log.Warn("self service request for a profile not offered to the device", "device", deviceID, "profile", r.Profile)
			continue
		}
		if err := s.cfg.Store.SetSelfServiceInstall(ctx, s.cfg.TenantID, deviceID, r.Profile, r.User, r.Install); err != nil {
			s.log.Error("self service", "device", deviceID, "err", err)
			continue
		}
		action := "selfservice.removed"
		if r.Install {
			action = "selfservice.installed"
		}
		s.audit(ctx, "device:"+deviceID, action, r.Profile, map[string]any{"user": r.User})
		changed = true
	}
	if changed {
		s.changed(ctx)
	}
}
