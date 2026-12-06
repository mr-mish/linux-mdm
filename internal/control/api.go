package control

import (
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

//go:embed console.html
var consoleHTML []byte

// TenantView is a tenant as the API returns it (no secrets).
type TenantView struct {
	Slug              string            `json:"slug"`
	Name              string            `json:"name"`
	Provider          string            `json:"provider"`
	Region            string            `json:"region"`
	Size              string            `json:"size"`
	Ref               string            `json:"ref"`
	Version           string            `json:"version,omitempty"`
	Status            string            `json:"status"`
	Step              string            `json:"step,omitempty"`
	Error             string            `json:"error,omitempty"`
	URL               string            `json:"url,omitempty"`
	PublicHost        string            `json:"public_host,omitempty"`
	CAFingerprint     string            `json:"ca_fingerprint,omitempty"`
	SigningKeyExpires *time.Time        `json:"signing_key_expires,omitempty"`
	Resources         map[string]string `json:"resources,omitempty"`
	SnapshotID        string            `json:"snapshot_id,omitempty"`
	CreatedAt         time.Time         `json:"created_at"`
	UpdatedAt         time.Time         `json:"updated_at"`
}

func view(t *Tenant) TenantView {
	v := TenantView{
		Slug: t.Slug, Name: t.Name, Provider: t.Provider, Region: t.Region, Size: t.Size, Ref: t.Ref, Version: t.Version,
		Status: t.Status, Step: t.Step, Error: t.Error, URL: t.URL(), PublicHost: t.PublicHost, CAFingerprint: t.CAFingerprint,
		Resources: t.Resources, SnapshotID: t.SnapshotID, CreatedAt: t.CreatedAt, UpdatedAt: t.UpdatedAt,
	}
	if !t.SigningKeyExpires.IsZero() {
		e := t.SigningKeyExpires
		v.SigningKeyExpires = &e
	}
	return v
}

// API serves the control plane's HTTP API and console page. Every /v1
// call needs the operator token as a Bearer token.
type API struct {
	M     *Manager
	Token string
}

func (a *API) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'")
		w.Write(consoleHTML)
	})
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok\n")) })
	m.HandleFunc("GET /v1/tenants", a.auth(a.list))
	m.HandleFunc("POST /v1/tenants", a.auth(a.create))
	m.HandleFunc("POST /v1/tenants/upgrade", a.auth(a.upgradeAll))
	m.HandleFunc("GET /v1/tenants/{slug}", a.auth(a.get))
	m.HandleFunc("GET /v1/tenants/{slug}/credentials", a.auth(a.credentials))
	m.HandleFunc("POST /v1/tenants/{slug}/enrollment", a.auth(a.enrollment))
	m.HandleFunc("POST /v1/tenants/{slug}/upgrade", a.auth(a.upgrade))
	m.HandleFunc("POST /v1/tenants/{slug}/suspend", a.auth(a.suspend))
	m.HandleFunc("POST /v1/tenants/{slug}/resume", a.auth(a.resume))
	m.HandleFunc("POST /v1/tenants/{slug}/rotate-key", a.auth(a.rotateKey))
	m.HandleFunc("DELETE /v1/tenants/{slug}", a.auth(a.delete))
	return m
}

func (a *API) auth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || a.Token == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(a.Token)) != 1 {
			writeError(w, http.StatusUnauthorized, errors.New("missing or wrong operator token"))
			return
		}
		h(w, r)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

func status(err error) int {
	if errors.Is(err, ErrNotFound) {
		return http.StatusNotFound
	}
	return http.StatusBadRequest
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if r.ContentLength == 0 {
		return true
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, errors.New("invalid JSON body"))
		return false
	}
	return true
}

func (a *API) list(w http.ResponseWriter, r *http.Request) {
	out := []TenantView{}
	for _, t := range a.M.Store.List() {
		out = append(out, view(t))
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) get(w http.ResponseWriter, r *http.Request) {
	t, err := a.M.Store.Get(r.PathValue("slug"))
	if err != nil {
		writeError(w, status(err), err)
		return
	}
	writeJSON(w, http.StatusOK, view(t))
}

func (a *API) create(w http.ResponseWriter, r *http.Request) {
	var req CreateRequest
	if !decode(w, r, &req) {
		return
	}
	t, err := a.M.Create(r.Context(), req)
	if err != nil {
		writeError(w, status(err), err)
		return
	}
	writeJSON(w, http.StatusAccepted, view(t))
}

func (a *API) credentials(w http.ResponseWriter, r *http.Request) {
	c, err := a.M.Credentials(r.PathValue("slug"))
	if err != nil {
		writeError(w, status(err), err)
		return
	}
	writeJSON(w, http.StatusOK, c)
}

func (a *API) enrollment(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TTLHours int `json:"ttl_hours"`
	}
	if !decode(w, r, &req) {
		return
	}
	enr, err := a.M.Enrollment(r.Context(), r.PathValue("slug"), req.TTLHours)
	if err != nil {
		writeError(w, status(err), err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"enrollment": enr})
}

type refRequest struct {
	Ref string `json:"ref"`
}

func (a *API) upgrade(w http.ResponseWriter, r *http.Request) {
	var req refRequest
	if !decode(w, r, &req) {
		return
	}
	t, err := a.M.Upgrade(r.Context(), r.PathValue("slug"), req.Ref)
	if err != nil {
		writeError(w, status(err), err)
		return
	}
	writeJSON(w, http.StatusAccepted, view(t))
}

func (a *API) upgradeAll(w http.ResponseWriter, r *http.Request) {
	var req refRequest
	if !decode(w, r, &req) {
		return
	}
	if req.Ref == "" {
		writeError(w, http.StatusBadRequest, errors.New("give the ref to upgrade every tenant to"))
		return
	}
	slugs, err := a.M.UpgradeAll(r.Context(), req.Ref)
	if err != nil {
		writeError(w, status(err), err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"tenants": slugs, "ref": req.Ref})
}

func (a *API) suspend(w http.ResponseWriter, r *http.Request) {
	t, err := a.M.Suspend(r.Context(), r.PathValue("slug"))
	if err != nil {
		writeError(w, status(err), err)
		return
	}
	writeJSON(w, http.StatusOK, view(t))
}

func (a *API) resume(w http.ResponseWriter, r *http.Request) {
	t, err := a.M.Resume(r.Context(), r.PathValue("slug"))
	if err != nil {
		writeError(w, status(err), err)
		return
	}
	writeJSON(w, http.StatusOK, view(t))
}

func (a *API) rotateKey(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ValidDays int `json:"valid_days"`
	}
	if !decode(w, r, &req) {
		return
	}
	t, err := a.M.RotateKey(r.Context(), r.PathValue("slug"), time.Duration(req.ValidDays)*24*time.Hour)
	if err != nil {
		writeError(w, status(err), err)
		return
	}
	writeJSON(w, http.StatusOK, view(t))
}

func (a *API) delete(w http.ResponseWriter, r *http.Request) {
	t, err := a.M.Delete(r.Context(), r.PathValue("slug"), r.URL.Query().Get("confirm"))
	if err != nil {
		writeError(w, status(err), err)
		return
	}
	writeJSON(w, http.StatusAccepted, view(t))
}
