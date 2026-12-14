// Package server implements the linux-mdm server: the enrollment API, the
// admin API and the WebSocket gateway that devices stay connected to.
package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mr-mish/linux-mdm/internal/pki"
	"github.com/mr-mish/linux-mdm/internal/plugins/registry"
	"github.com/mr-mish/linux-mdm/internal/protocol"
	"github.com/mr-mish/linux-mdm/internal/signing"
	"github.com/mr-mish/linux-mdm/internal/store"
	"github.com/mr-mish/linux-mdm/internal/version"
)

// Config configures a Server.
type Config struct {
	// PublicURL is the https URL devices use to reach the server, e.g.
	// https://mdm.example.com:8443. It goes into enrollment strings.
	PublicURL string
	// ExtraHosts are additional DNS names or IPs for the server certificate.
	ExtraHosts []string
	// AdminToken authorizes the admin API (Bearer token).
	AdminToken string
	Store      store.Store
	CA         *pki.CA
	// PQCA, if set, is the ML-DSA-87 device CA. Devices that ask for it
	// (see pki.ALPNPostQuantum) get an ML-DSA-87 server chain, and
	// ML-DSA-87 device keys get certificates from it.
	PQCA *pki.CA
	// Signer holds the online signing key and its root-issued cert.
	Signer *signing.Signer
	// RootPublic is the tenant root public key handed to devices at
	// enrollment. The root private key never lives on the server.
	RootPublic ed25519.PublicKey
	TenantID   string

	// Notifier fans out "desired state changed" across gateway nodes.
	// Defaults to a LocalNotifier (single node).
	Notifier Notifier

	// DownloadsDir holds agent packages (.deb/.rpm) served to devices at
	// /downloads/ for install.sh. Empty disables downloads.
	DownloadsDir string

	// Console is the built admin web console, served at /. Nil serves a
	// short note on how to build it.
	Console fs.FS

	// ValidateSettings checks a declaration's settings when a profile is
	// saved. Defaults to the plugin catalog (registry.Validate).
	ValidateSettings func(domain string, settings json.RawMessage) error

	DeviceCertValidity time.Duration
	Heartbeat          time.Duration
	// GroupRefresh is how often smart groups are re-evaluated without a
	// trigger, for time-based criteria. Default 5 minutes.
	GroupRefresh time.Duration
	// CheckIn is how often devices run their recurring check-in
	// policies. Default 15 minutes.
	CheckIn time.Duration
	Logger  *slog.Logger
}

// Server is the linux-mdm server.
type Server struct {
	cfg Config
	log *slog.Logger
	hub *hub
	// releases caches the agent packages offered for self-update.
	releases releaseCache
	mux      *http.ServeMux
	tlsCfg   *tls.Config
	// groupMu serialises smart group re-evaluation.
	groupMu sync.Mutex
	// logins throttles failed console sign-ins.
	logins loginLimiter
}

// New validates the config and builds a server.
func New(cfg Config) (*Server, error) {
	if cfg.Store == nil || cfg.CA == nil || cfg.Signer == nil {
		return nil, errors.New("store, CA and signer are required")
	}
	if len(cfg.AdminToken) < 16 {
		return nil, errors.New("admin token must be at least 16 characters")
	}
	if cfg.TenantID == "" {
		cfg.TenantID = store.DefaultTenant
	}
	if cfg.DeviceCertValidity == 0 {
		cfg.DeviceCertValidity = 365 * 24 * time.Hour
	}
	if cfg.Heartbeat == 0 {
		cfg.Heartbeat = 30 * time.Second
	}
	if cfg.GroupRefresh == 0 {
		cfg.GroupRefresh = 5 * time.Minute
	}
	if cfg.CheckIn == 0 {
		cfg.CheckIn = 15 * time.Minute
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Notifier == nil {
		cfg.Notifier = &LocalNotifier{}
	}
	if cfg.ValidateSettings == nil {
		cfg.ValidateSettings = registry.Validate
	}
	if err := cfg.Signer.Cert.Verify(cfg.RootPublic, cfg.TenantID, time.Now()); err != nil {
		return nil, fmt.Errorf("signing certificate does not verify against the root key: %w", err)
	}
	if cfg.Signer.PQKey != nil {
		if cfg.Signer.Endorsement == nil {
			return nil, errors.New("an ML-DSA-87 signing key needs the root endorsement")
		}
		pqRoot, err := cfg.Signer.Endorsement.Verify(cfg.RootPublic, cfg.TenantID)
		if err != nil {
			return nil, err
		}
		if _, err := cfg.Signer.Cert.VerifyPQ(pqRoot, cfg.TenantID); err != nil {
			return nil, fmt.Errorf("signing certificate does not verify against the ML-DSA-87 root: %w", err)
		}
	}
	u, err := url.Parse(cfg.PublicURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return nil, fmt.Errorf("public URL must be https://host[:port], got %q", cfg.PublicURL)
	}
	hosts := append([]string{u.Hostname(), "localhost", "127.0.0.1", "::1"}, cfg.ExtraHosts...)
	serverCert, err := cfg.CA.IssueServerCert(hosts, 2*365*24*time.Hour)
	if err != nil {
		return nil, err
	}
	clientCAs := cfg.CA.Pool()
	var pqCert *tls.Certificate
	if cfg.PQCA != nil {
		if !cfg.PQCA.PostQuantum() {
			return nil, errors.New("the post-quantum device CA must use ML-DSA")
		}
		c, err := cfg.PQCA.IssueServerCert(hosts, 2*365*24*time.Hour)
		if err != nil {
			return nil, err
		}
		pqCert = &c
		clientCAs.AddCert(cfg.PQCA.Cert)
	}
	s := &Server{cfg: cfg, log: cfg.Logger, hub: newHub()}
	s.tlsCfg = &tls.Config{
		// TLS 1.3 only, with post-quantum key exchange (see pki.ServerCurves).
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: slices.Clone(pki.ServerCurves),
		// The ML-DSA-87 chain only for agents that trust its CA and ask
		// for it; browsers, curl, mdmctl and older agents get ECDSA.
		GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if pqCert != nil && slices.Contains(h.SupportedProtos, pki.ALPNPostQuantum) && h.SupportsCertificate(pqCert) == nil {
				return pqCert, nil
			}
			return &serverCert, nil
		},
		ClientCAs: clientCAs,
		// Enrollment happens before the device has a certificate, so
		// client certs are optional at the TLS layer and required by
		// the gateway handler.
		ClientAuth: tls.VerifyClientCertIfGiven,
	}
	s.routes()
	return s, nil
}

// TLSConfig returns the server's TLS configuration.
func (s *Server) TLSConfig() *tls.Config { return s.tlsCfg }

// Handler returns the HTTP handler.
func (s *Server) Handler() http.Handler { return s.mux }

// Serve serves HTTPS on ln until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           s.mux,
		TLSConfig:         s.tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelDebug),
	}
	s.cfg.Notifier.Subscribe(ctx, s.onChange)
	go s.refreshLoop(ctx, s.cfg.GroupRefresh)
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(tls.NewListener(ln, s.tlsCfg)) }()
	select {
	case <-ctx.Done():
		s.hub.closeAll()
		shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shCtx)
		return nil
	case err := <-errc:
		return err
	}
}

func (s *Server) routes() {
	m := http.NewServeMux()
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok\n")) })
	m.HandleFunc("POST /v1/enroll", s.handleEnroll)
	m.HandleFunc("GET /v1/ws", s.handleWS)
	m.HandleFunc("POST /v1/renew", s.handleRenew)
	m.HandleFunc("GET /ca.crt", s.handleCACert)
	m.HandleFunc("GET /install.sh", s.handleInstallScript)
	m.HandleFunc("GET /downloads/{name}", s.handleDownload)
	m.HandleFunc("POST /v1/auth/login", s.handleLogin)
	m.HandleFunc("POST /v1/auth/logout", s.handleLogout)
	m.HandleFunc("GET /v1/admin/me", s.admin(s.handleMe))
	m.HandleFunc("PUT /v1/admin/me/password", s.require(store.RoleViewer, s.handleChangeOwnPassword))
	m.HandleFunc("GET /v1/admin/users", s.admin(s.handleListUsers))
	m.HandleFunc("POST /v1/admin/users", s.require(store.RoleAdmin, s.handleCreateUser))
	m.HandleFunc("GET /v1/admin/users/{id}", s.admin(s.handleGetUser))
	m.HandleFunc("PUT /v1/admin/users/{id}", s.require(store.RoleAdmin, s.handleUpdateUser))
	m.HandleFunc("DELETE /v1/admin/users/{id}", s.require(store.RoleAdmin, s.handleDeleteUser))
	m.HandleFunc("PUT /v1/admin/users/{id}/password", s.require(store.RoleAdmin, s.handleSetUserPassword))
	m.HandleFunc("GET /v1/admin/user-groups", s.admin(s.handleListUserGroups))
	m.HandleFunc("POST /v1/admin/user-groups", s.require(store.RoleAdmin, s.handleCreateUserGroup))
	m.HandleFunc("GET /v1/admin/user-groups/{id}", s.admin(s.handleGetUserGroup))
	m.HandleFunc("PUT /v1/admin/user-groups/{id}", s.require(store.RoleAdmin, s.handleUpdateUserGroup))
	m.HandleFunc("DELETE /v1/admin/user-groups/{id}", s.require(store.RoleAdmin, s.handleDeleteUserGroup))
	m.HandleFunc("GET /v1/admin/scim", s.require(store.RoleAdmin, s.handleSCIMInfo))
	m.HandleFunc("POST /v1/admin/scim/tokens", s.require(store.RoleAdmin, s.handleCreateSCIMToken))
	m.HandleFunc("DELETE /v1/admin/scim/tokens/{id}", s.require(store.RoleAdmin, s.handleDeleteSCIMToken))
	m.HandleFunc("PUT /v1/admin/devices/{id}/user", s.admin(s.handleSetDeviceUser))
	m.HandleFunc("POST /v1/auth/invite", s.handleAcceptInvite)
	m.HandleFunc("POST /v1/admin/users/{id}/invite", s.require(store.RoleAdmin, s.handleInviteUser))
	m.HandleFunc("POST /v1/admin/users/{id}/suspend", s.require(store.RoleAdmin, s.handleSuspendUser))
	m.HandleFunc("POST /v1/admin/users/{id}/activate", s.require(store.RoleAdmin, s.handleActivateUser))
	m.HandleFunc("POST /v1/admin/users/{id}/deprovision", s.require(store.RoleAdmin, s.handleDeprovisionUser))
	m.HandleFunc("GET /v1/admin/users/{id}/timeline", s.admin(s.handleUserTimeline))
	m.HandleFunc("GET /v1/admin/security", s.admin(s.handleSecurity))
	m.HandleFunc("GET /v1/admin/settings/crypto", s.admin(s.handleGetCrypto))
	m.HandleFunc("PUT /v1/admin/settings/crypto", s.require(store.RoleAdmin, s.handlePutCrypto))
	m.HandleFunc("GET /v1/admin/settings/lifecycle", s.admin(s.handleGetLifecycle))
	m.HandleFunc("PUT /v1/admin/settings/lifecycle", s.require(store.RoleAdmin, s.handlePutLifecycle))
	m.HandleFunc("GET /v1/admin/devices/{id}/timeline", s.admin(s.handleDeviceTimeline))
	m.HandleFunc("PUT /v1/admin/devices/{id}/details", s.admin(s.handleSetDeviceDetails))
	m.HandleFunc("DELETE /v1/admin/devices/{id}/review", s.admin(s.handleClearReview))
	m.HandleFunc("DELETE /v1/admin/devices/{id}", s.admin(s.handleDeleteDevice))
	m.HandleFunc("GET /v1/admin/prestage", s.admin(s.handleListPrestages))
	m.HandleFunc("POST /v1/admin/prestage", s.admin(s.handleCreatePrestage))
	m.HandleFunc("POST /v1/admin/prestage/import", s.admin(s.handleImportPrestage))
	m.HandleFunc("GET /v1/admin/prestage/{id}", s.admin(s.handleGetPrestage))
	m.HandleFunc("PUT /v1/admin/prestage/{id}", s.admin(s.handleUpdatePrestage))
	m.HandleFunc("DELETE /v1/admin/prestage/{id}", s.admin(s.handleDeletePrestage))
	m.HandleFunc("POST /v1/admin/assignments/import", s.admin(s.handleImportAssignments))
	s.scimRoutes(m)
	m.HandleFunc("POST /v1/admin/enrollment-tokens", s.admin(s.handleCreateToken))
	m.HandleFunc("GET /v1/admin/devices", s.admin(s.handleListDevices))
	m.HandleFunc("GET /v1/admin/devices/{id}", s.admin(s.handleGetDevice))
	m.HandleFunc("POST /v1/admin/devices/{id}/revoke", s.admin(s.handleRevokeDevice))
	m.HandleFunc("GET /v1/admin/devices/{id}/status", s.admin(s.handleDeviceStatus))
	m.HandleFunc("POST /v1/admin/devices/{id}/actions", s.admin(s.handleCreateAction))
	m.HandleFunc("GET /v1/admin/devices/{id}/commands", s.admin(s.handleListCommands))
	m.HandleFunc("GET /v1/admin/versions", s.admin(s.handleVersions))
	m.HandleFunc("PUT /v1/admin/settings/agent-updates", s.require(store.RoleAdmin, s.handlePutUpdateSettings))
	m.HandleFunc("POST /v1/admin/agent-updates", s.admin(s.handleUpdateAgents))
	m.HandleFunc("GET /v1/admin/catalog", s.admin(s.handleCatalog))
	m.HandleFunc("POST /v1/admin/profiles/yaml/parse", s.require(store.RoleViewer, s.handleParseYAML))
	m.HandleFunc("POST /v1/admin/profiles/yaml/render", s.require(store.RoleViewer, s.handleRenderYAML))
	m.HandleFunc("GET /v1/admin/profiles/{name}/yaml", s.admin(s.handleExportYAML))
	m.HandleFunc("GET /v1/admin/profiles", s.admin(s.handleListProfiles))
	m.HandleFunc("GET /v1/admin/profiles/{name}", s.admin(s.handleGetProfile))
	m.HandleFunc("PUT /v1/admin/profiles/{name}", s.admin(s.handlePutProfile))
	m.HandleFunc("DELETE /v1/admin/profiles/{name}", s.admin(s.handleDeleteProfile))
	m.HandleFunc("PUT /v1/admin/profiles/{name}/assignments", s.admin(s.handleAssign))
	m.HandleFunc("GET /v1/admin/audit", s.admin(s.handleAudit))
	m.HandleFunc("GET /v1/admin/groups", s.admin(s.handleListGroups))
	m.HandleFunc("POST /v1/admin/groups/preview", s.require(store.RoleViewer, s.handlePreviewGroup))
	m.HandleFunc("GET /v1/admin/groups/{name}", s.admin(s.handleGetGroup))
	m.HandleFunc("PUT /v1/admin/groups/{name}", s.admin(s.handlePutGroup))
	m.HandleFunc("DELETE /v1/admin/groups/{name}", s.admin(s.handleDeleteGroup))
	m.HandleFunc("GET /v1/admin/inventory/fields", s.admin(s.handleInventoryFields))
	m.HandleFunc("GET /v1/admin/attributes", s.admin(s.handleListAttributes))
	m.HandleFunc("GET /v1/admin/attributes/{name}", s.admin(s.handleGetAttribute))
	m.HandleFunc("PUT /v1/admin/attributes/{name}", s.admin(s.handlePutAttribute))
	m.HandleFunc("DELETE /v1/admin/attributes/{name}", s.admin(s.handleDeleteAttribute))
	m.HandleFunc("PUT /v1/admin/devices/{id}/attributes/{name}", s.admin(s.handleSetAttributeValue))
	m.HandleFunc("GET /v1/admin/devices/{id}/policy-runs", s.admin(s.handlePolicyRuns))
	m.HandleFunc("GET /v1/admin/scripts", s.admin(s.handleListScripts))
	m.HandleFunc("GET /v1/admin/scripts/{name}", s.admin(s.handleGetScript))
	m.HandleFunc("PUT /v1/admin/scripts/{name}", s.admin(s.handlePutScript))
	m.HandleFunc("DELETE /v1/admin/scripts/{name}", s.admin(s.handleDeleteScript))
	m.HandleFunc("GET /v1/admin/policies", s.admin(s.handleListPolicies))
	m.HandleFunc("GET /v1/admin/policies/{name}", s.admin(s.handleGetPolicy))
	m.HandleFunc("PUT /v1/admin/policies/{name}", s.admin(s.handlePutPolicy))
	m.HandleFunc("DELETE /v1/admin/policies/{name}", s.admin(s.handleDeletePolicy))
	m.HandleFunc("POST /v1/admin/policies/{name}/flush", s.admin(s.handleFlushPolicy))
	m.HandleFunc("GET /v1/admin/policies/{name}/runs", s.admin(s.handlePolicyRuns))
	m.Handle("GET /", s.console())
	s.mux = m
}

// console serves the admin web UI. It holds no secrets; it calls the
// admin API with the token the admin types in.
func (s *Server) console() http.Handler {
	if s.cfg.Console == nil {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Write([]byte("linux-mdm server is running. The web console was not built into this binary; run `make web build`.\n"))
		})
	}
	files := http.FileServerFS(s.cfg.Console)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		if strings.HasPrefix(r.URL.Path, "/assets/") {
			h.Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			h.Set("Cache-Control", "no-cache")
		}
		files.ServeHTTP(w, r)
	})
}

// --- helpers ---

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, protocol.Error{Code: code, Message: msg})
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func (s *Server) audit(ctx context.Context, actor, action, target string, detail any) {
	var raw json.RawMessage
	if detail != nil {
		raw, _ = json.Marshal(detail)
	}
	if err := s.cfg.Store.AppendAudit(ctx, store.AuditEntry{TenantID: s.cfg.TenantID, Actor: actor, Action: action, Target: target, Detail: raw}); err != nil {
		s.log.Error("audit write failed", "action", action, "err", err)
	}
}

// --- enrollment ---

func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	var req protocol.EnrollRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if req.Token == "" || len(req.CSR) == 0 {
		writeErr(w, http.StatusBadRequest, "bad_request", "token and csr are required")
		return
	}
	deviceID := "dev_" + randomHex(10)
	cert, pqCA, err := s.signDevice(req.CSR, deviceID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_csr", err.Error())
		return
	}
	d := &store.Device{
		ID:           deviceID,
		Hostname:     req.Device.Hostname,
		OSID:         req.Device.OSID,
		OSVersion:    req.Device.OSVersion,
		OSPretty:     req.Device.OSPretty,
		Kernel:       req.Device.Kernel,
		Arch:         req.Device.Arch,
		AgentVersion: req.Device.AgentVersion,
		MachineID:    req.Device.MachineID,
		Serial:       req.Device.Serial,
		CertSerial:   cert.SerialNumber.Text(16),
	}
	if err := s.cfg.Store.EnrollDevice(r.Context(), store.HashToken(req.Token), d); err != nil {
		if errors.Is(err, store.ErrTokenInvalid) {
			writeErr(w, http.StatusForbidden, "token_invalid", err.Error())
			return
		}
		s.log.Error("enroll failed", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "enrollment failed")
		return
	}
	s.audit(r.Context(), "device:"+deviceID, "device.enrolled", deviceID, map[string]string{
		"hostname": d.Hostname, "os": d.OSPretty, "arch": d.Arch,
	})
	s.log.Info("device enrolled", "device", deviceID, "hostname", d.Hostname, "os", d.OSPretty, "arch", d.Arch)
	// The same machine enrolling again takes over its old record; a new
	// machine may have been pre-staged.
	if !s.adoptPrevious(r.Context(), d) {
		s.claimPrestage(r.Context(), d)
	}
	writeJSON(w, http.StatusOK, protocol.EnrollResponse{
		DeviceID:        deviceID,
		TenantID:        d.TenantID,
		Certificate:     pki.EncodeCertPEM(cert),
		CA:              pki.EncodeCertPEM(s.cfg.CA.Cert),
		RootPublic:      s.cfg.RootPublic,
		RootEndorsement: s.cfg.Signer.Endorsement,
		PQCA:            pqCA,
		GatewayURL:      strings.Replace(strings.TrimRight(s.cfg.PublicURL, "/"), "https://", "wss://", 1) + "/v1/ws",
	})
}

// signDevice issues a device certificate: from the ML-DSA-87 CA for an
// ML-DSA key when the server has one, otherwise from the ECDSA CA. It
// returns the ML-DSA-87 CA's PEM when that CA signed.
func (s *Server) signDevice(csr []byte, deviceID string) (*x509.Certificate, []byte, error) {
	if s.cfg.PQCA != nil && pki.CSRPostQuantum(csr) {
		cert, err := s.cfg.PQCA.SignDeviceCSR(csr, deviceID, s.cfg.DeviceCertValidity)
		return cert, pki.EncodeCertPEM(s.cfg.PQCA.Cert), err
	}
	cert, err := s.cfg.CA.SignDeviceCSR(csr, deviceID, s.cfg.DeviceCertValidity)
	return cert, nil, err
}

// pqCAFingerprint is the ML-DSA-87 CA's SHA-384 for enrollment strings.
func (s *Server) pqCAFingerprint() string {
	if s.cfg.PQCA == nil {
		return ""
	}
	return pki.Fingerprint384(s.cfg.PQCA.Cert)
}

// --- admin API ---

// CreateTokenRequest is the body of POST /v1/admin/enrollment-tokens.
type CreateTokenRequest struct {
	Label    string `json:"label"`
	TTLHours int    `json:"ttl_hours"`
}

// CreateTokenResponse is returned by POST /v1/admin/enrollment-tokens.
type CreateTokenResponse struct {
	Enrollment string    `json:"enrollment"`
	ExpiresAt  time.Time `json:"expires_at"`
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	var req CreateTokenRequest
	if r.ContentLength != 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
			return
		}
	}
	if req.TTLHours <= 0 {
		req.TTLHours = 24
	}
	if req.TTLHours > 24*30 {
		writeErr(w, http.StatusBadRequest, "bad_request", "ttl_hours must be at most 720")
		return
	}
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "rng failed")
		return
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	expires := time.Now().Add(time.Duration(req.TTLHours) * time.Hour).UTC()
	if err := s.cfg.Store.CreateEnrollmentToken(r.Context(), s.cfg.TenantID, store.HashToken(token), req.Label, expires); err != nil {
		s.log.Error("create token failed", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "could not create token")
		return
	}
	s.audit(r.Context(), actor(r.Context()), "enrollment_token.created", req.Label, map[string]any{"expires_at": expires})
	writeJSON(w, http.StatusCreated, CreateTokenResponse{
		Enrollment: protocol.EnrollmentInfo{ServerURL: strings.TrimRight(s.cfg.PublicURL, "/"), Token: token, CAFingerprint: s.cfg.CA.Fingerprint(), PQCAFingerprint: s.pqCAFingerprint()}.Encode(),
		ExpiresAt:  expires,
	})
}

// DeviceView is a device as returned by the admin API.
type DeviceView struct {
	store.Device
	Online bool `json:"online"`
	// Compliance counts declarations by state (applied, drifted, failed,
	// unsupported, pending). Only set in the device list.
	Compliance map[string]int `json:"compliance,omitempty"`
	// AgentOutdated is set when the server has a newer agent version.
	AgentOutdated bool `json:"agent_outdated"`
	// AgentManualUpdate is set for an outdated agent too old to update
	// itself; rerunning install.sh on the device updates it.
	AgentManualUpdate bool `json:"agent_manual_update,omitempty"`
	// User is the user the device is assigned to.
	User *DeviceOwner `json:"user,omitempty"`
	// State is the lifecycle state: enrolled, inactive, lost, revoked,
	// retired or replaced.
	State string `json:"state"`
	// LastUser is the last user who logged in on the device (agents from
	// 0.13.0), and SuggestedUser the directory user it matches, for an
	// unassigned device.
	LastUser      string       `json:"last_user,omitempty"`
	SuggestedUser *DeviceOwner `json:"suggested_user,omitempty"`
}

func (s *Server) deviceView(d *store.Device, agentVer string, inactive time.Duration) DeviceView {
	out := version.Outdated(d.AgentVersion, agentVer)
	return DeviceView{Device: *d, Online: s.hub.online(d.ID), AgentOutdated: out, AgentManualUpdate: out && !canSelfUpdate(d.AgentVersion),
		State: d.State(time.Now(), inactive)}
}

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request) {
	devs, err := s.cfg.Store.ListDevices(r.Context(), s.cfg.TenantID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "list failed")
		return
	}
	out := make([]DeviceView, 0, len(devs))
	agentVer := s.agentRelease().Version
	inactive := s.lifecycle(r.Context()).inactiveAfter()
	ix, _ := s.loadUsers(r.Context())
	for _, d := range devs {
		v := s.deviceView(&d, agentVer, inactive)
		if ix != nil {
			v.User = ix.ownerOf(d.ID)
			s.fillLastUser(r.Context(), &v, ix)
		}
		v.Compliance = map[string]int{}
		if decls, err := s.declarationViews(r.Context(), &d); err == nil {
			for _, dv := range decls {
				v.Compliance[dv.State]++
			}
		}
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleGetDevice(w http.ResponseWriter, r *http.Request) {
	d, err := s.cfg.Store.GetDevice(r.Context(), r.PathValue("id"))
	if err != nil || d.TenantID != s.cfg.TenantID {
		writeErr(w, http.StatusNotFound, "not_found", "device not found")
		return
	}
	v := s.deviceView(d, s.agentRelease().Version, s.lifecycle(r.Context()).inactiveAfter())
	if ix, err := s.loadUsers(r.Context()); err == nil {
		v.User = ix.ownerOf(d.ID)
		s.fillLastUser(r.Context(), &v, ix)
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleRevokeDevice(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	d, err := s.cfg.Store.GetDevice(r.Context(), id)
	if err != nil || d.TenantID != s.cfg.TenantID {
		writeErr(w, http.StatusNotFound, "not_found", "device not found")
		return
	}
	if err := s.cfg.Store.RevokeDevice(r.Context(), id, time.Now()); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "revoke failed")
		return
	}
	s.hub.disconnect(id)
	s.audit(r.Context(), actor(r.Context()), "device.revoked", id, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	entries, err := s.cfg.Store.ListAudit(r.Context(), s.cfg.TenantID, 200)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "audit read failed")
		return
	}
	if entries == nil {
		entries = []store.AuditEntry{}
	}
	writeJSON(w, http.StatusOK, entries)
}

// deviceFromTLS returns the device ID from a verified client certificate.
func deviceFromTLS(r *http.Request) (*x509.Certificate, bool) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return nil, false
	}
	return r.TLS.VerifiedChains[0][0], true
}
