package control

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/mr-mish/linux-mdm/internal/pki"
	"github.com/mr-mish/linux-mdm/internal/signing"
)

// Manager runs tenant operations. Long operations (create, upgrade,
// delete) run in the background; the tenant's Status and Step show their
// progress.
type Manager struct {
	Store     *Store
	Sealer    *Sealer
	Provider  Provider
	Connector Connector
	// AuthorizedKey is the control plane's SSH public key line.
	AuthorizedKey string
	// RepoURL is the repository tenant servers install from.
	RepoURL string
	// DefaultRef is the ref new tenants get (default "main").
	DefaultRef string
	// AdminSources limit SSH on tenant servers (CIDRs).
	AdminSources []string
	// SigningKeyValidity defaults to 90 days, like `mdmctl keys init`.
	SigningKeyValidity time.Duration
	// ReadyTimeout bounds the wait for a new server (default 30m: it
	// builds the server image on first boot).
	ReadyTimeout time.Duration
	// Poll is how often to check on a booting server (default 15s).
	Poll time.Duration
	// HTTPClient builds a client that trusts a tenant CA; tests override
	// it.
	HTTPClient func(ca *x509.Certificate) *http.Client
	// URL returns a tenant server's base URL; defaults to Tenant.URL.
	URL func(t *Tenant) string
	Log *slog.Logger

	mu   sync.Mutex
	busy map[string]bool
	wg   sync.WaitGroup
}

// CreateRequest is a new tenant.
type CreateRequest struct {
	Slug   string `json:"slug"`
	Name   string `json:"name"`
	Region string `json:"region"`
	Size   string `json:"size"`
	Ref    string `json:"ref"`
}

// Defaults for new tenants.
const (
	DefaultRegion = "fra1"
	DefaultSize   = "s-1vcpu-2gb"
)

func (m *Manager) log() *slog.Logger {
	if m.Log != nil {
		return m.Log
	}
	return slog.Default()
}

// Recover marks operations a restart interrupted as failed, so they can
// be retried or cleaned up.
//
// It also re-seals secrets still in the pre-0.15.0 XChaCha20-Poly1305
// format with AES-256-GCM.
func (m *Manager) Recover() {
	for _, t := range m.Store.List() {
		if m.Sealer.Legacy(t.Slug, t.Sealed) {
			if err := m.saveSecrets(t.Slug, func(*Secrets) {}); err != nil {
				m.log().Error("re-seal tenant secrets with AES-256-GCM", "tenant", t.Slug, "err", err)
			} else {
				m.log().Info("re-sealed tenant secrets with AES-256-GCM", "tenant", t.Slug)
			}
		}
		if Busy(t.Status) {
			m.Store.Update(t.Slug, func(t *Tenant) error {
				t.Error = "interrupted by a control plane restart during: " + t.Step
				t.Status = StatusFailed
				return nil
			})
		}
	}
}

// Wait waits for background operations (tests, shutdown).
func (m *Manager) Wait() { m.wg.Wait() }

// claim marks a tenant busy; it fails if another operation runs.
func (m *Manager) claim(slug string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.busy == nil {
		m.busy = map[string]bool{}
	}
	if m.busy[slug] {
		return fmt.Errorf("tenant %s is busy with another operation", slug)
	}
	m.busy[slug] = true
	return nil
}

func (m *Manager) release(slug string) {
	m.mu.Lock()
	delete(m.busy, slug)
	m.mu.Unlock()
}

// background runs op for a tenant, recording failure.
func (m *Manager) background(slug string, op func(ctx context.Context) error) {
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		defer m.release(slug)
		if err := op(context.Background()); err != nil {
			m.log().Error("tenant operation failed", "tenant", slug, "err", err)
			m.Store.Update(slug, func(t *Tenant) error {
				t.Status = StatusFailed
				t.Error = err.Error()
				return nil
			})
		}
	}()
}

func (m *Manager) step(slug, step string) {
	m.log().Info("tenant", "tenant", slug, "step", step)
	m.Store.Update(slug, func(t *Tenant) error { t.Step = step; return nil })
}

// Create validates the request, records the tenant and starts
// provisioning it in the background.
func (m *Manager) Create(ctx context.Context, req CreateRequest) (*Tenant, error) {
	req.Slug = strings.TrimSpace(req.Slug)
	if err := ValidSlug(req.Slug); err != nil {
		return nil, err
	}
	if req.Name == "" {
		req.Name = req.Slug
	}
	if req.Region == "" {
		req.Region = DefaultRegion
	}
	if req.Size == "" {
		req.Size = DefaultSize
	}
	if req.Ref == "" {
		req.Ref = m.DefaultRef
	}
	if req.Ref == "" {
		req.Ref = "main"
	}
	if _, err := m.Store.Get(req.Slug); err == nil {
		return nil, fmt.Errorf("tenant %q already exists", req.Slug)
	}
	// Check before anything costs money.
	if err := m.Provider.Check(ctx, req.Region, req.Size); err != nil {
		return nil, err
	}
	root, err := signing.GenerateKey()
	if err != nil {
		return nil, err
	}
	pqRoot, err := signing.GeneratePQKey()
	if err != nil {
		return nil, err
	}
	hostSeed := randomSeed()
	sec := &Secrets{AdminToken: randomHex(32), DBPassword: randomHex(24), RootKey: root.Seed(), PQRootKey: pqRoot.Bytes(), HostKey: hostSeed}
	sealed, err := m.Sealer.Seal(req.Slug, sec)
	if err != nil {
		return nil, err
	}
	_, hostPub, err := hostKeyFromSeed(hostSeed)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	t := &Tenant{
		Slug: req.Slug, Name: req.Name, Provider: m.Provider.Name(), Region: req.Region, Size: req.Size, Ref: req.Ref,
		Status: StatusProvisioning, Step: "queued", HostKey: hostPub, CreatedAt: now, UpdatedAt: now, Sealed: sealed,
	}
	if err := m.claim(req.Slug); err != nil {
		return nil, err
	}
	if err := m.Store.Insert(t); err != nil {
		m.release(req.Slug)
		return nil, err
	}
	m.background(req.Slug, func(ctx context.Context) error { return m.provision(ctx, req.Slug) })
	return t, nil
}

func randomSeed() []byte {
	b := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func (m *Manager) secrets(t *Tenant) (*Secrets, error) {
	return m.Sealer.Open(t.Slug, t.Sealed)
}

func (m *Manager) saveSecrets(slug string, fn func(*Secrets)) error {
	_, err := m.Store.Update(slug, func(t *Tenant) error {
		sec, err := m.secrets(t)
		if err != nil {
			return err
		}
		fn(sec)
		sealed, err := m.Sealer.Seal(slug, sec)
		if err != nil {
			return err
		}
		t.Sealed = sealed
		return nil
	})
	return err
}

func (m *Manager) validity() time.Duration {
	if m.SigningKeyValidity > 0 {
		return m.SigningKeyValidity
	}
	return 90 * 24 * time.Hour
}

func (m *Manager) provision(ctx context.Context, slug string) error {
	t, err := m.Store.Get(slug)
	if err != nil {
		return err
	}
	sec, err := m.secrets(t)
	if err != nil {
		return err
	}

	m.step(slug, "issuing a signing key")
	pqRoot, err := sec.pqRoot()
	if err != nil {
		return err
	}
	files, cert, err := IssueServerKeys(ed25519.NewKeyFromSeed(sec.RootKey), pqRoot, slug, m.validity())
	if err != nil {
		return err
	}

	m.step(slug, "reserving an IP address")
	ip, err := m.Provider.ReserveIP(ctx, t.Region)
	if err != nil {
		return err
	}
	if err := checkPublicHost(ip); err != nil {
		return err
	}
	t, err = m.Store.Update(slug, func(t *Tenant) error {
		t.PublicHost = ip
		t.SigningKeyExpires = cert.NotAfter
		return nil
	})
	if err != nil {
		return err
	}

	hostPEM, _, err := hostKeyFromSeed(sec.HostKey)
	if err != nil {
		return err
	}
	boot := &BootConfig{
		Slug: slug, RepoURL: m.RepoURL, Ref: t.Ref, PublicHost: ip, AdminToken: sec.AdminToken, DBPassword: sec.DBPassword,
		ServerKeys: files, HostKey: hostPEM, AuthorizedKey: m.AuthorizedKey,
	}
	userData, err := BootScript(boot)
	if err != nil {
		return err
	}

	m.step(slug, "creating the server")
	cctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	res, err := m.Provider.CreateServer(cctx, ServerSpec{
		Name: "mdm-" + slug, Region: t.Region, Size: t.Size, UserData: userData, Boot: boot,
		Tags: []string{"linux-mdm", "tenant-" + slug}, AdminSources: m.AdminSources,
	}, ip)
	cancel()
	if len(res) > 0 {
		m.Store.Update(slug, func(t *Tenant) error { t.Resources = res; return nil })
	}
	if err != nil {
		return err
	}

	m.step(slug, "installing the MDM server (first boot builds it; this takes several minutes)")
	if err := m.waitProvisioned(ctx, slug); err != nil {
		return err
	}

	t, _ = m.Store.Get(slug)
	m.step(slug, "reading the server's device CA")
	if err := m.readCA(ctx, t, sec); err != nil {
		return err
	}

	m.step(slug, "checking the server from outside")
	t, _ = m.Store.Get(slug)
	v, err := m.serverVersion(ctx, t, sec)
	if err != nil {
		return fmt.Errorf("the server is up, but its admin API is not reachable at %s: %w", m.url(t), err)
	}
	m.step(slug, "creating a first enrollment token")
	enr, err := m.mintEnrollment(ctx, t, sec, 72)
	if err != nil {
		return err
	}
	if err := m.saveSecrets(slug, func(s *Secrets) { s.Enrollment = enr }); err != nil {
		return err
	}
	_, err = m.Store.Update(slug, func(t *Tenant) error {
		t.Version = v
		t.Status = StatusReady
		t.Step = ""
		t.Error = ""
		return nil
	})
	return err
}

func (m *Manager) poll() time.Duration {
	if m.Poll > 0 {
		return m.Poll
	}
	return 15 * time.Second
}

func (m *Manager) waitProvisioned(ctx context.Context, slug string) error {
	timeout := m.ReadyTimeout
	if timeout == 0 {
		timeout = 30 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var last error
	for {
		t, err := m.Store.Get(slug)
		if err != nil {
			return err
		}
		sec, err := m.secrets(t)
		if err != nil {
			return err
		}
		h, err := m.Connector.Connect(ctx, t, sec)
		if err == nil {
			ok, perr := h.Provisioned(ctx)
			h.Close()
			if ok {
				return nil
			}
			if perr != nil && !errors.Is(perr, errNotReady) {
				return perr
			}
			last = perr
		} else {
			last = err
		}
		select {
		case <-ctx.Done():
			if last == nil {
				last = errors.New("still installing")
			}
			return fmt.Errorf("the server was not ready after %s (%v); it is kept for debugging: see /var/log/mdm-provision.log on it", timeout, last)
		case <-time.After(m.poll()):
		}
	}
}

func (m *Manager) readCA(ctx context.Context, t *Tenant, sec *Secrets) error {
	h, err := m.Connector.Connect(ctx, t, sec)
	if err != nil {
		return err
	}
	defer h.Close()
	b, err := h.CACert(ctx)
	if err != nil {
		return err
	}
	ca, err := pki.ParseCertPEM(b)
	if err != nil {
		return fmt.Errorf("the server's CA: %w", err)
	}
	_, err = m.Store.Update(t.Slug, func(t *Tenant) error {
		t.CAPEM = string(b)
		t.CAFingerprint = pki.Fingerprint(ca)
		return nil
	})
	return err
}

func (m *Manager) url(t *Tenant) string {
	if m.URL != nil {
		return m.URL(t)
	}
	return t.URL()
}

// adminCall calls a tenant server's admin API, trusting only its CA.
func (m *Manager) adminCall(ctx context.Context, t *Tenant, sec *Secrets, method, path string, body, out any) error {
	ca, err := pki.ParseCertPEM([]byte(t.CAPEM))
	if err != nil {
		return fmt.Errorf("tenant CA: %w", err)
	}
	var c *http.Client
	if m.HTTPClient != nil {
		c = m.HTTPClient(ca)
	} else {
		pool := x509.NewCertPool()
		pool.AddCert(ca)
		c = &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: pki.AdminTLS(pool)}}
	}
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, m.url(t)+path, r)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+sec.AdminToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s %s: %s: %s", method, path, resp.Status, strings.TrimSpace(string(b)))
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}

func (m *Manager) serverVersion(ctx context.Context, t *Tenant, sec *Secrets) (string, error) {
	var v struct {
		ServerVersion string `json:"server_version"`
	}
	// The address can take a moment to route after the IP is assigned.
	var err error
	for i := 0; i < 10; i++ {
		if err = m.adminCall(ctx, t, sec, "GET", "/v1/admin/versions", nil, &v); err == nil {
			return v.ServerVersion, nil
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(m.poll() / 3):
		}
	}
	return "", err
}

func (m *Manager) mintEnrollment(ctx context.Context, t *Tenant, sec *Secrets, ttlHours int) (string, error) {
	var resp struct {
		Enrollment string `json:"enrollment"`
	}
	if err := m.adminCall(ctx, t, sec, "POST", "/v1/admin/enrollment-tokens", map[string]any{"label": "mdm-control", "ttl_hours": ttlHours}, &resp); err != nil {
		return "", err
	}
	return resp.Enrollment, nil
}

// Credentials are what an operator needs to run a tenant server.
type Credentials struct {
	Slug          string `json:"slug"`
	URL           string `json:"url"`
	AdminToken    string `json:"admin_token"`
	CAPEM         string `json:"ca_pem"`
	CAFingerprint string `json:"ca_fingerprint"`
	// Enrollment is the latest enrollment string (single use).
	Enrollment string `json:"enrollment,omitempty"`
}

// Credentials returns a tenant's admin login and CA.
func (m *Manager) Credentials(slug string) (*Credentials, error) {
	t, err := m.Store.Get(slug)
	if err != nil {
		return nil, err
	}
	sec, err := m.secrets(t)
	if err != nil {
		return nil, err
	}
	return &Credentials{Slug: slug, URL: m.url(t), AdminToken: sec.AdminToken, CAPEM: t.CAPEM, CAFingerprint: t.CAFingerprint, Enrollment: sec.Enrollment}, nil
}

// readyTenant loads a tenant that must be ready (or failed, to retry an
// operation on a server that exists).
func (m *Manager) readyTenant(slug string, allow ...string) (*Tenant, *Secrets, error) {
	t, err := m.Store.Get(slug)
	if err != nil {
		return nil, nil, err
	}
	ok := t.Status == StatusReady
	for _, s := range allow {
		ok = ok || t.Status == s
	}
	if !ok {
		return nil, nil, fmt.Errorf("tenant %s is %s", slug, t.Status)
	}
	sec, err := m.secrets(t)
	return t, sec, err
}

// Enrollment mints a new enrollment string on a tenant server.
func (m *Manager) Enrollment(ctx context.Context, slug string, ttlHours int) (string, error) {
	t, sec, err := m.readyTenant(slug)
	if err != nil {
		return "", err
	}
	if ttlHours <= 0 {
		ttlHours = 24
	}
	enr, err := m.mintEnrollment(ctx, t, sec, ttlHours)
	if err != nil {
		return "", err
	}
	return enr, m.saveSecrets(slug, func(s *Secrets) { s.Enrollment = enr })
}

// Upgrade upgrades a tenant server to ref in the background.
func (m *Manager) Upgrade(ctx context.Context, slug, ref string) (*Tenant, error) {
	t, _, err := m.readyTenant(slug, StatusFailed)
	if err != nil {
		return nil, err
	}
	if t.CAPEM == "" {
		return nil, fmt.Errorf("tenant %s never finished provisioning; delete it and create it again", slug)
	}
	if ref == "" {
		ref = t.Ref
	}
	if err := m.claim(slug); err != nil {
		return nil, err
	}
	t, err = m.Store.Update(slug, func(t *Tenant) error {
		t.Status, t.Step, t.Error = StatusUpgrading, "upgrading to "+ref, ""
		return nil
	})
	if err != nil {
		m.release(slug)
		return nil, err
	}
	m.background(slug, func(ctx context.Context) error { return m.upgrade(ctx, slug, ref) })
	return t, nil
}

func (m *Manager) upgrade(ctx context.Context, slug, ref string) error {
	t, err := m.Store.Get(slug)
	if err != nil {
		return err
	}
	sec, err := m.secrets(t)
	if err != nil {
		return err
	}
	h, err := m.Connector.Connect(ctx, t, sec)
	if err != nil {
		return err
	}
	ctx2, cancel := context.WithTimeout(ctx, 40*time.Minute)
	out, err := h.Upgrade(ctx2, ref)
	cancel()
	h.Close()
	if err != nil {
		return fmt.Errorf("upgrade to %s failed (the script rolls back on failure): %v\n%s", ref, err, tail(out, 25))
	}
	v, err := m.serverVersion(ctx, t, sec)
	if err != nil {
		return fmt.Errorf("upgraded, but the admin API does not answer: %w", err)
	}
	_, err = m.Store.Update(slug, func(t *Tenant) error {
		t.Ref, t.Version, t.Status, t.Step, t.Error = ref, v, StatusReady, "", ""
		return nil
	})
	return err
}

// UpgradeAll upgrades every ready tenant to ref, one at a time, and stops
// at the first failure.
func (m *Manager) UpgradeAll(ctx context.Context, ref string) ([]string, error) {
	var slugs []string
	for _, t := range m.Store.List() {
		if t.Status == StatusReady {
			slugs = append(slugs, t.Slug)
		}
	}
	if len(slugs) == 0 {
		return nil, errors.New("no ready tenants to upgrade")
	}
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		for _, s := range slugs {
			if _, err := m.Upgrade(context.Background(), s, ref); err != nil {
				m.log().Error("upgrade all: stopping", "tenant", s, "err", err)
				return
			}
			// Wait for this one before starting the next.
			for {
				time.Sleep(m.poll() / 5)
				t, err := m.Store.Get(s)
				if err != nil || !Busy(t.Status) {
					if err != nil || t.Status != StatusReady {
						m.log().Error("upgrade all: stopping after a failed upgrade", "tenant", s)
						return
					}
					break
				}
			}
		}
	}()
	return slugs, nil
}

// Suspend powers a tenant server off. Its data stays.
func (m *Manager) Suspend(ctx context.Context, slug string) (*Tenant, error) {
	t, _, err := m.readyTenant(slug)
	if err != nil {
		return nil, err
	}
	if err := m.claim(slug); err != nil {
		return nil, err
	}
	defer m.release(slug)
	if err := m.Provider.PowerOff(ctx, t.Resources); err != nil {
		return nil, err
	}
	return m.Store.Update(slug, func(t *Tenant) error { t.Status, t.Step = StatusSuspended, ""; return nil })
}

// Resume powers a suspended tenant server back on.
func (m *Manager) Resume(ctx context.Context, slug string) (*Tenant, error) {
	t, err := m.Store.Get(slug)
	if err != nil {
		return nil, err
	}
	if t.Status != StatusSuspended {
		return nil, fmt.Errorf("tenant %s is %s, not suspended", slug, t.Status)
	}
	if err := m.claim(slug); err != nil {
		return nil, err
	}
	defer m.release(slug)
	if err := m.Provider.PowerOn(ctx, t.Resources); err != nil {
		return nil, err
	}
	return m.Store.Update(slug, func(t *Tenant) error { t.Status = StatusReady; return nil })
}

// RotateKey issues a new signing key for a tenant from its root key and
// installs it. Devices keep working: they trust the root.
func (m *Manager) RotateKey(ctx context.Context, slug string, validFor time.Duration) (*Tenant, error) {
	t, sec, err := m.readyTenant(slug)
	if err != nil {
		return nil, err
	}
	if validFor <= 0 {
		validFor = m.validity()
	}
	if err := m.claim(slug); err != nil {
		return nil, err
	}
	defer m.release(slug)
	// A tenant made before ML-DSA-87 roots existed gets one now. Its
	// devices pin it from the ed25519 root's endorsement.
	if len(sec.PQRootKey) == 0 {
		k, err := signing.GeneratePQKey()
		if err != nil {
			return nil, err
		}
		if err := m.saveSecrets(slug, func(s *Secrets) { s.PQRootKey = k.Bytes() }); err != nil {
			return nil, err
		}
		sec.PQRootKey = k.Bytes()
	}
	pqRoot, err := sec.pqRoot()
	if err != nil {
		return nil, err
	}
	files, cert, err := IssueServerKeys(ed25519.NewKeyFromSeed(sec.RootKey), pqRoot, slug, validFor)
	if err != nil {
		return nil, err
	}
	h, err := m.Connector.Connect(ctx, t, sec)
	if err != nil {
		return nil, err
	}
	defer h.Close()
	if err := h.InstallServerKeys(ctx, files); err != nil {
		return nil, err
	}
	return m.Store.Update(slug, func(t *Tenant) error { t.SigningKeyExpires = cert.NotAfter; return nil })
}

// Delete takes a final snapshot of a tenant server, then deletes it and
// releases its address, in the background. confirm must repeat the slug.
// A tenant whose provisioning failed is cleaned up without a snapshot.
func (m *Manager) Delete(ctx context.Context, slug, confirm string) (*Tenant, error) {
	if confirm != slug {
		return nil, fmt.Errorf("to delete tenant %s, confirm with its slug", slug)
	}
	t, err := m.Store.Get(slug)
	if err != nil {
		return nil, err
	}
	if t.Status == StatusDeleted {
		return nil, fmt.Errorf("tenant %s is already deleted", slug)
	}
	if err := m.claim(slug); err != nil {
		return nil, err
	}
	snapshot := t.Status == StatusReady || t.Status == StatusSuspended || (t.Status == StatusFailed && t.CAPEM != "")
	t, err = m.Store.Update(slug, func(t *Tenant) error { t.Status, t.Step, t.Error = StatusDeleting, "deleting", ""; return nil })
	if err != nil {
		m.release(slug)
		return nil, err
	}
	m.background(slug, func(ctx context.Context) error {
		t, err := m.Store.Get(slug)
		if err != nil {
			return err
		}
		if snapshot && t.Resources["server"] != "" {
			m.step(slug, "powering off for the final snapshot")
			if err := m.Provider.PowerOff(ctx, t.Resources); err != nil {
				return err
			}
			m.step(slug, "taking the final snapshot")
			name := fmt.Sprintf("mdm-%s-final-%s", slug, time.Now().UTC().Format("20060102-150405"))
			id, err := m.Provider.Snapshot(ctx, t.Resources, name)
			if err != nil {
				return fmt.Errorf("final snapshot failed, nothing was deleted: %w", err)
			}
			m.Store.Update(slug, func(t *Tenant) error { t.SnapshotID = id; return nil })
		}
		m.step(slug, "deleting the server")
		if err := m.Provider.Destroy(ctx, t.Resources); err != nil {
			return err
		}
		m.step(slug, "releasing the IP address")
		if err := m.Provider.ReleaseIP(ctx, t.PublicHost); err != nil {
			return err
		}
		_, err = m.Store.Update(slug, func(t *Tenant) error {
			t.Status, t.Step, t.Resources = StatusDeleted, "", nil
			// The secrets stay sealed in case the snapshot is restored.
			return nil
		})
		return err
	})
	return t, nil
}

func tail(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
