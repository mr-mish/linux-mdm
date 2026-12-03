package server

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/mr-mish/linux-mdm/internal/store"
)

// reservedProfile reports whether a profile is kept by the server itself
// (such as the one that carries extension attribute scripts). Admins don't
// see or edit these.
func reservedProfile(name string) bool { return strings.HasPrefix(name, "_") }

// checkScope makes sure every scope entry names something that exists.
func (s *Server) checkScope(ctx context.Context, sc store.Scope) error {
	for _, list := range [][]string{sc.Targets, sc.Exclusions} {
		for _, t := range list {
			if t == store.AssignAll {
				continue
			}
			if g, ok := store.GroupName(t); ok {
				if _, err := s.cfg.Store.GetGroup(ctx, s.cfg.TenantID, g); err != nil {
					return fmt.Errorf("unknown group %q", g)
				}
				continue
			}
			if d, err := s.cfg.Store.GetDevice(ctx, t); err != nil || d.TenantID != s.cfg.TenantID {
				return fmt.Errorf("unknown device %q", t)
			}
		}
	}
	return nil
}

// resolver turns scopes into sets of device IDs, using current group
// membership.
type resolver struct {
	devices []string
	members map[string][]string // group name -> device IDs
}

func (s *Server) newResolver(ctx context.Context) (*resolver, error) {
	devs, err := s.cfg.Store.ListDevices(ctx, s.cfg.TenantID)
	if err != nil {
		return nil, err
	}
	gs, err := s.cfg.Store.ListGroups(ctx, s.cfg.TenantID)
	if err != nil {
		return nil, err
	}
	r := &resolver{members: map[string][]string{}}
	for _, d := range devs {
		if d.RevokedAt == nil {
			r.devices = append(r.devices, d.ID)
		}
	}
	for _, g := range gs {
		r.members[g.Name] = g.Members
	}
	return r, nil
}

func (r *resolver) matches(list []string, id string) bool {
	for _, t := range list {
		if t == store.AssignAll || t == id {
			return true
		}
		if g, ok := store.GroupName(t); ok && slices.Contains(r.members[g], id) {
			return true
		}
	}
	return false
}

// devicesIn returns the devices a scope covers today.
func (r *resolver) devicesIn(targets, exclusions []string) []string {
	var out []string
	for _, id := range r.devices {
		if r.matches(targets, id) && !r.matches(exclusions, id) {
			out = append(out, id)
		}
	}
	return out
}

// checkConflicts implements the conflict rule: two profiles that land on
// the same device must not configure the same domain. Overlap is judged
// on today's devices and groups, and two profiles that both target "all"
// with no exclusions always overlap. Smart groups can still bring two
// such profiles together later; the bundle then keeps one and reports the
// other as a conflict on the device.
func (s *Server) checkConflicts(ctx context.Context, profiles []store.Profile) error {
	r, err := s.newResolver(ctx)
	if err != nil {
		return err
	}
	everyone := func(p store.Profile) bool {
		return slices.Contains(p.Targets, store.AssignAll) && len(p.Exclusions) == 0
	}
	overlap := func(a, b store.Profile) bool {
		if len(a.Targets) == 0 || len(b.Targets) == 0 {
			return false
		}
		if everyone(a) || everyone(b) {
			return true
		}
		in := r.devicesIn(b.Targets, b.Exclusions)
		for _, id := range r.devicesIn(a.Targets, a.Exclusions) {
			if slices.Contains(in, id) {
				return true
			}
		}
		return false
	}
	var problems []string
	for i := range profiles {
		for j := i + 1; j < len(profiles); j++ {
			a, b := profiles[i], profiles[j]
			if !overlap(a, b) {
				continue
			}
			for _, da := range a.Declarations {
				for _, db := range b.Declarations {
					if dom := domainOf(da); dom != "" && dom == domainOf(db) {
						problems = append(problems, fmt.Sprintf("%s is configured by both %q and %q", dom, a.Name, b.Name))
					}
				}
			}
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return fmt.Errorf("conflict: %s", strings.Join(slices.Compact(problems), "; "))
	}
	return nil
}

// resolveDomainConflicts keeps one declaration per domain when profiles
// that overlap only through group membership configure the same domain.
// The first profile by name wins; the rest are returned with a reason.
func resolveDomainConflicts(decls []store.AssignedDeclaration) ([]store.AssignedDeclaration, map[string]string) {
	order := slices.Clone(decls)
	sort.SliceStable(order, func(i, j int) bool { return order[i].Profile < order[j].Profile })
	owner := map[string]string{}
	skipped := map[string]string{}
	for _, d := range order {
		dom := domainOf(d.Declaration)
		if dom == "" {
			continue
		}
		if p, ok := owner[dom]; ok && p != d.Profile {
			skipped[d.Identifier] = fmt.Sprintf("%s is also configured by profile %q, which takes precedence", dom, p)
			continue
		}
		owner[dom] = d.Profile
	}
	var kept []store.AssignedDeclaration
	for _, d := range decls {
		if _, ok := skipped[d.Identifier]; !ok {
			kept = append(kept, d)
		}
	}
	return kept, skipped
}

// deviceGroups lists the groups a device belongs to.
func (s *Server) deviceGroups(ctx context.Context, id string) []string {
	out := []string{}
	gs, _ := s.cfg.Store.ListGroups(ctx, s.cfg.TenantID)
	for _, g := range gs {
		if slices.Contains(g.Members, id) {
			out = append(out, g.Name)
		}
	}
	return out
}
