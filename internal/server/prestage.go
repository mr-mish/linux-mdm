package server

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/mr-mish/linux-mdm/internal/store"
)

// Pre-staging: device records made before a device enrolls, and CSV
// imports of pre-stage records and device assignments.

// PrestageRequest is the body of POST /v1/admin/prestage and PUT
// /v1/admin/prestage/{id}. User is a user ID, user name or email.
type PrestageRequest struct {
	Serial    string   `json:"serial"`
	MachineID string   `json:"machine_id"`
	Hostname  string   `json:"hostname"`
	User      string   `json:"user"`
	Ownership string   `json:"ownership"`
	AssetTag  string   `json:"asset_tag"`
	Groups    []string `json:"groups"`
	Note      string   `json:"note"`
}

// PrestageView is a pre-stage record with its user and state.
type PrestageView struct {
	store.Prestage
	// State is prestaged until a device claims the record, then enrolled.
	State string       `json:"state"`
	Owner *DeviceOwner `json:"owner,omitempty"`
}

func (s *Server) prestageView(x *store.Prestage, ix *userIndex) PrestageView {
	v := PrestageView{Prestage: *x, State: store.DevicePrestaged}
	if x.ClaimedBy != "" {
		v.State = store.DeviceEnrolled
	}
	if ix != nil {
		if u := ix.byID[x.UserID]; u != nil {
			v.Owner = ownerView(u)
		}
	}
	return v
}

// findUser resolves a user ID, user name or email.
func (ix *userIndex) find(ref string) *store.User {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil
	}
	if u := ix.byID[ref]; u != nil {
		return u
	}
	for i := range ix.users {
		u := &ix.users[i]
		if strings.EqualFold(u.UserName, ref) || (u.Email != "" && strings.EqualFold(u.Email, ref)) {
			return u
		}
	}
	return nil
}

// toPrestage checks a request and fills x from it.
func (s *Server) toPrestage(ctx context.Context, req *PrestageRequest, ix *userIndex, x *store.Prestage) error {
	x.Serial, x.MachineID, x.Hostname = strings.TrimSpace(req.Serial), strings.TrimSpace(req.MachineID), strings.TrimSpace(req.Hostname)
	if x.Serial == "" && x.MachineID == "" && x.Hostname == "" {
		return errors.New("give a serial number, machine ID or hostname to match the device by")
	}
	for _, f := range []string{x.Serial, x.MachineID, x.Hostname, req.AssetTag} {
		if len(f) > 128 {
			return errors.New("serial, machine ID, hostname and asset tag must be at most 128 characters")
		}
	}
	x.UserID = ""
	if strings.TrimSpace(req.User) != "" {
		u := ix.find(req.User)
		if u == nil {
			return fmt.Errorf("no user %q", req.User)
		}
		if u.State == store.UserDeprovisioned {
			return fmt.Errorf("user %s is deprovisioned", u.UserName)
		}
		x.UserID = u.ID
	}
	x.Ownership = req.Ownership
	if x.Ownership == "" {
		x.Ownership = store.OwnershipCompany
	}
	if !store.ValidOwnership(x.Ownership) {
		return errors.New("ownership must be company, personal or shared")
	}
	x.AssetTag = strings.TrimSpace(req.AssetTag)
	x.Groups = []string{}
	for _, g := range req.Groups {
		g = strings.TrimSpace(g)
		if g == "" || slices.Contains(x.Groups, g) {
			continue
		}
		grp, err := s.cfg.Store.GetGroup(ctx, s.cfg.TenantID, g)
		if err != nil {
			return fmt.Errorf("no device group %q", g)
		}
		if grp.Smart {
			return fmt.Errorf("%s is a smart group; a device joins it by its criteria", g)
		}
		x.Groups = append(x.Groups, g)
	}
	if len(req.Note) > 1000 {
		return errors.New("note must be at most 1000 characters")
	}
	x.Note = req.Note
	return nil
}

// clash returns an unclaimed record, other than id, that matches the same
// device as x.
func clash(list []store.Prestage, x *store.Prestage, id string) *store.Prestage {
	for i := range list {
		o := &list[i]
		if o.ID != id && o.ClaimedBy == "" && o.Matches(x.Serial, x.MachineID, x.Hostname) {
			return o
		}
	}
	return nil
}

func (s *Server) handleListPrestages(w http.ResponseWriter, r *http.Request) {
	list, err := s.cfg.Store.ListPrestages(r.Context(), s.cfg.TenantID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "list failed")
		return
	}
	ix, _ := s.loadUsers(r.Context())
	out := make([]PrestageView, 0, len(list))
	for i := range list {
		out = append(out, s.prestageView(&list[i], ix))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleGetPrestage(w http.ResponseWriter, r *http.Request) {
	x, err := s.cfg.Store.GetPrestage(r.Context(), s.cfg.TenantID, r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "pre-stage record not found")
		return
	}
	ix, _ := s.loadUsers(r.Context())
	writeJSON(w, http.StatusOK, s.prestageView(x, ix))
}

func (s *Server) handleCreatePrestage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req PrestageRequest
	if !decodeBody(w, r, &req) {
		return
	}
	x, err := s.createPrestage(ctx, &req, nil, nil)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid", err.Error())
		return
	}
	ix, _ := s.loadUsers(ctx)
	writeJSON(w, http.StatusCreated, s.prestageView(x, ix))
}

// createPrestage checks and stores one record. ix and list are loaded
// when nil; an import passes them so each row sees the rows before it.
func (s *Server) createPrestage(ctx context.Context, req *PrestageRequest, ix *userIndex, list *[]store.Prestage) (*store.Prestage, error) {
	var err error
	if ix == nil {
		if ix, err = s.loadUsers(ctx); err != nil {
			return nil, err
		}
	}
	if list == nil {
		l, err := s.cfg.Store.ListPrestages(ctx, s.cfg.TenantID)
		if err != nil {
			return nil, err
		}
		list = &l
	}
	x := &store.Prestage{ID: "pre_" + randomHex(8), TenantID: s.cfg.TenantID}
	if err := s.toPrestage(ctx, req, ix, x); err != nil {
		return nil, err
	}
	if o := clash(*list, x, ""); o != nil {
		return nil, fmt.Errorf("pre-stage record %s already matches this device", o.ID)
	}
	if err := s.cfg.Store.CreatePrestage(ctx, x); err != nil {
		return nil, err
	}
	*list = append(*list, *x)
	s.audit(ctx, actor(ctx), "prestage.created", x.ID, map[string]any{"serial": x.Serial, "machine_id": x.MachineID, "hostname": x.Hostname, "user_id": x.UserID})
	return x, nil
}

func (s *Server) handleUpdatePrestage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	x, err := s.cfg.Store.GetPrestage(ctx, s.cfg.TenantID, r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "pre-stage record not found")
		return
	}
	if x.ClaimedBy != "" {
		writeErr(w, http.StatusConflict, "claimed", "device "+x.ClaimedBy+" already enrolled with this record; change the device instead")
		return
	}
	var req PrestageRequest
	if !decodeBody(w, r, &req) {
		return
	}
	ix, err := s.loadUsers(ctx)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "read failed")
		return
	}
	if err := s.toPrestage(ctx, &req, ix, x); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid", err.Error())
		return
	}
	list, _ := s.cfg.Store.ListPrestages(ctx, s.cfg.TenantID)
	if o := clash(list, x, x.ID); o != nil {
		writeErr(w, http.StatusConflict, "exists", "pre-stage record "+o.ID+" already matches this device")
		return
	}
	if err := s.cfg.Store.UpdatePrestage(ctx, x); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "could not save")
		return
	}
	s.audit(ctx, actor(ctx), "prestage.updated", x.ID, map[string]any{"serial": x.Serial, "machine_id": x.MachineID, "hostname": x.Hostname, "user_id": x.UserID})
	writeJSON(w, http.StatusOK, s.prestageView(x, ix))
}

func (s *Server) handleDeletePrestage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	if err := s.cfg.Store.DeletePrestage(ctx, s.cfg.TenantID, id); err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "pre-stage record not found")
		return
	}
	s.audit(ctx, actor(ctx), "prestage.deleted", id, nil)
	w.WriteHeader(http.StatusNoContent)
}

// claimPrestage gives an enrolling device the pre-stage record that
// matches it, if there is one.
func (s *Server) claimPrestage(ctx context.Context, d *store.Device) {
	list, err := s.cfg.Store.ListPrestages(ctx, s.cfg.TenantID)
	if err != nil {
		return
	}
	// Serial and machine ID identify a machine better than its hostname.
	var x *store.Prestage
	for _, by := range []func(p *store.Prestage) bool{
		func(p *store.Prestage) bool { return p.Matches(d.Serial, "", "") },
		func(p *store.Prestage) bool { return p.Matches("", d.MachineID, "") },
		func(p *store.Prestage) bool { return p.Matches("", "", d.Hostname) },
	} {
		for i := range list {
			if list[i].ClaimedBy == "" && by(&list[i]) {
				x = &list[i]
				break
			}
		}
		if x != nil {
			break
		}
	}
	if x == nil {
		return
	}
	if err := s.cfg.Store.ClaimPrestage(ctx, s.cfg.TenantID, x.ID, d.ID, time.Now()); err != nil {
		return
	}
	_ = s.cfg.Store.SetDevicePrestage(ctx, d.ID, x.ID)
	_ = s.cfg.Store.SetDeviceDetails(ctx, d.ID, x.Ownership, x.AssetTag)
	detail := map[string]any{"prestage_id": x.ID}
	if x.UserID != "" && s.cfg.Store.SetDeviceUser(ctx, s.cfg.TenantID, d.ID, x.UserID) == nil {
		detail["user_id"] = x.UserID
	}
	var joined []string
	for _, name := range x.Groups {
		g, err := s.cfg.Store.GetGroup(ctx, s.cfg.TenantID, name)
		if err != nil || g.Smart {
			continue
		}
		if !slices.Contains(g.Members, d.ID) {
			g.Members = append(g.Members, d.ID)
			if s.cfg.Store.PutGroup(ctx, s.cfg.TenantID, g) != nil {
				continue
			}
		}
		joined = append(joined, name)
	}
	detail["groups"] = joined
	s.audit(ctx, "device:"+d.ID, "device.prestage_claimed", d.ID, detail)
	s.audit(ctx, "device:"+d.ID, "prestage.claimed", x.ID, map[string]string{"device_id": d.ID})
}

// --- CSV imports ---

// ImportRequest is the body of the CSV import routes.
type ImportRequest struct {
	CSV string `json:"csv"`
	// DryRun checks every row and changes nothing.
	DryRun bool `json:"dry_run"`
}

// ImportRow is the outcome of one CSV row.
type ImportRow struct {
	Line   int    `json:"line"`
	OK     bool   `json:"ok"`
	Error  string `json:"error,omitempty"`
	Result string `json:"result,omitempty"`
}

// ImportResult is returned by the CSV import routes.
type ImportResult struct {
	DryRun bool        `json:"dry_run"`
	Done   int         `json:"done"`
	Failed int         `json:"failed"`
	Rows   []ImportRow `json:"rows"`
}

// readCSV reads a CSV with a header row into maps keyed by lower-case
// column name. Lines starting with # are skipped.
func readCSV(text string, known ...string) ([]map[string]string, []int, error) {
	cr := csv.NewReader(strings.NewReader(text))
	cr.FieldsPerRecord = -1
	cr.TrimLeadingSpace = true
	cr.Comment = '#'
	head, err := cr.Read()
	if err != nil {
		return nil, nil, errors.New("the CSV has no header row")
	}
	for i, h := range head {
		head[i] = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(h, "\ufeff")))
		if !slices.Contains(known, head[i]) {
			return nil, nil, fmt.Errorf("unknown column %q; columns are %s", h, strings.Join(known, ", "))
		}
	}
	var rows []map[string]string
	var lines []int
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, err
		}
		line, _ := cr.FieldPos(0)
		m := map[string]string{}
		empty := true
		for i, v := range rec {
			if i < len(head) {
				m[head[i]] = strings.TrimSpace(v)
				empty = empty && m[head[i]] == ""
			}
		}
		if !empty {
			rows = append(rows, m)
			lines = append(lines, line)
		}
		if len(rows) > 5000 {
			return nil, nil, errors.New("import at most 5000 rows at a time")
		}
	}
	return rows, lines, nil
}

func (res *ImportResult) add(line int, err error, result string) {
	row := ImportRow{Line: line, OK: err == nil, Result: result}
	if err != nil {
		row.Error = err.Error()
		res.Failed++
	} else {
		res.Done++
	}
	res.Rows = append(res.Rows, row)
}

// handleImportPrestage imports pre-stage records. Columns: serial,
// machine_id, hostname, user, ownership, asset_tag, groups (separated by
// ";"), note.
func (s *Server) handleImportPrestage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req ImportRequest
	if !decodeBody(w, r, &req) {
		return
	}
	rows, lines, err := readCSV(req.CSV, "serial", "machine_id", "hostname", "user", "ownership", "asset_tag", "groups", "note")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid", err.Error())
		return
	}
	ix, err := s.loadUsers(ctx)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "read failed")
		return
	}
	list, err := s.cfg.Store.ListPrestages(ctx, s.cfg.TenantID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "read failed")
		return
	}
	res := ImportResult{DryRun: req.DryRun, Rows: []ImportRow{}}
	for i, row := range rows {
		pr := PrestageRequest{Serial: row["serial"], MachineID: row["machine_id"], Hostname: row["hostname"], User: row["user"],
			Ownership: strings.ToLower(row["ownership"]), AssetTag: row["asset_tag"], Note: row["note"]}
		if row["groups"] != "" {
			pr.Groups = strings.Split(row["groups"], ";")
		}
		if req.DryRun {
			x := &store.Prestage{}
			err := s.toPrestage(ctx, &pr, ix, x)
			if err == nil {
				if o := clash(list, x, ""); o != nil {
					err = fmt.Errorf("pre-stage record %s already matches this device", o.ID)
				} else {
					list = append(list, *x)
				}
			}
			res.add(lines[i], err, "")
			continue
		}
		x, err := s.createPrestage(ctx, &pr, ix, &list)
		id := ""
		if x != nil {
			id = x.ID
		}
		res.add(lines[i], err, id)
	}
	writeJSON(w, http.StatusOK, res)
}

// handleImportAssignments assigns enrolled devices in bulk. Columns:
// device (ID, hostname or serial), user (ID, user name or email; "none"
// clears it; empty keeps it), ownership, asset_tag (empty keeps them).
func (s *Server) handleImportAssignments(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req ImportRequest
	if !decodeBody(w, r, &req) {
		return
	}
	rows, lines, err := readCSV(req.CSV, "device", "user", "ownership", "asset_tag")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid", err.Error())
		return
	}
	devs, err := s.cfg.Store.ListDevices(ctx, s.cfg.TenantID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "read failed")
		return
	}
	ix, err := s.loadUsers(ctx)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "read failed")
		return
	}
	findDevice := func(ref string) (*store.Device, error) {
		var hit *store.Device
		for i := range devs {
			d := &devs[i]
			if !d.Managed() {
				continue
			}
			if d.ID == ref || strings.EqualFold(d.Hostname, ref) || (d.Serial != "" && strings.EqualFold(d.Serial, ref)) {
				if hit != nil && hit.ID != d.ID {
					return nil, fmt.Errorf("%q matches more than one device; use the device ID", ref)
				}
				hit = d
			}
		}
		if hit == nil {
			return nil, fmt.Errorf("no managed device %q", ref)
		}
		return hit, nil
	}
	res := ImportResult{DryRun: req.DryRun, Rows: []ImportRow{}}
	for i, row := range rows {
		err := func() error {
			if row["device"] == "" {
				return errors.New("device is empty")
			}
			d, err := findDevice(row["device"])
			if err != nil {
				return err
			}
			userID, setUser := "", false
			switch strings.ToLower(row["user"]) {
			case "":
			case "none", "-":
				setUser = true
			default:
				u := ix.find(row["user"])
				if u == nil {
					return fmt.Errorf("no user %q", row["user"])
				}
				if u.State == store.UserDeprovisioned {
					return fmt.Errorf("user %s is deprovisioned", u.UserName)
				}
				userID, setUser = u.ID, true
			}
			own, tag := d.Ownership, d.AssetTag
			if row["ownership"] != "" {
				own = strings.ToLower(row["ownership"])
				if !store.ValidOwnership(own) {
					return errors.New("ownership must be company, personal or shared")
				}
			}
			if row["asset_tag"] != "" {
				tag = row["asset_tag"]
			}
			if req.DryRun {
				return nil
			}
			if setUser {
				if err := s.assignDevice(ctx, d, userID, ix); err != nil {
					return err
				}
			}
			if own != d.Ownership || tag != d.AssetTag {
				if err := s.cfg.Store.SetDeviceDetails(ctx, d.ID, own, tag); err != nil {
					return err
				}
				s.audit(ctx, actor(ctx), "device.details_changed", d.ID, map[string]string{"ownership": own, "asset_tag": tag})
			}
			return nil
		}()
		res.add(lines[i], err, "")
	}
	if !req.DryRun && res.Done > 0 {
		s.userChanged(ctx)
	}
	writeJSON(w, http.StatusOK, res)
}
