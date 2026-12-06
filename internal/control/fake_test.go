package control

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/mr-mish/linux-mdm/internal/keys"
	"github.com/mr-mish/linux-mdm/internal/pki"
	"github.com/mr-mish/linux-mdm/internal/server"
	"github.com/mr-mish/linux-mdm/internal/store"
)

// fakeCloud is a Provider and Connector whose "servers" are real
// in-process MDM servers started from the boot configuration.
type fakeCloud struct {
	t  *testing.T
	mu sync.Mutex
	// calls records provider calls, in order.
	calls   []string
	nextIP  int
	servers map[string]*fakeServer // by server ID
	byHost  map[string]*fakeServer // by public host
	ips     map[string]bool
	snaps   []string

	checkErr  error
	bootFails bool
}

type fakeServer struct {
	id     string
	slug   string
	boot   *BootConfig
	ca     *pki.CA
	cancel context.CancelFunc
	url    string
	on     bool
	keys   *keys.ServerKeys
	ref    string
	failed bool
}

func newFakeCloud(t *testing.T) *fakeCloud {
	return &fakeCloud{t: t, servers: map[string]*fakeServer{}, byHost: map[string]*fakeServer{}, ips: map[string]bool{}}
}

func (f *fakeCloud) record(c string) {
	f.mu.Lock()
	f.calls = append(f.calls, c)
	f.mu.Unlock()
}

func (f *fakeCloud) Name() string { return "fake" }

func (f *fakeCloud) Check(ctx context.Context, region, size string) error {
	f.record("check")
	return f.checkErr
}

func (f *fakeCloud) ReserveIP(ctx context.Context, region string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextIP++
	ip := fmt.Sprintf("203.0.113.%d", f.nextIP)
	f.ips[ip] = true
	f.calls = append(f.calls, "reserve-ip")
	return ip, nil
}

// start runs the MDM server the way the boot script would set it up:
// with the key files it was given and the public host in its URL.
func (f *fakeCloud) start(s *fakeServer) {
	dir := f.t.TempDir()
	for name, b := range s.boot.ServerKeys {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			f.t.Fatal(err)
		}
	}
	k, err := keys.LoadServer(dir)
	if err != nil {
		f.t.Fatalf("server keys from boot config: %v", err)
	}
	if k.Root.TenantID != s.slug {
		f.t.Fatalf("keys are for tenant %q, want %q", k.Root.TenantID, s.slug)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		f.t.Fatal(err)
	}
	if s.url == "" {
		s.url = "https://" + ln.Addr().String()
	} else {
		ln.Close()
		// The previous run of this server may not have let go of it yet.
		for i := 0; ; i++ {
			ln, err = net.Listen("tcp", s.url[len("https://"):])
			if err == nil {
				break
			}
			if i == 100 {
				f.t.Fatal(err)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	st := store.NewMemory()
	st.EnsureTenant(context.Background(), s.slug, s.slug)
	srv, err := server.New(server.Config{
		PublicURL: s.url, ExtraHosts: []string{s.boot.PublicHost}, AdminToken: s.boot.AdminToken, Store: st, CA: s.ca,
		Signer: k.Signer, RootPublic: k.Root.PublicKey, TenantID: k.Root.TenantID,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		f.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel, s.on, s.keys = cancel, true, k
	go srv.Serve(ctx, ln)
	f.t.Cleanup(cancel)
}

func (f *fakeCloud) CreateServer(ctx context.Context, spec ServerSpec, ip string) (map[string]string, error) {
	if spec.Boot == nil || spec.UserData == "" {
		return nil, errors.New("no boot config")
	}
	ca, err := pki.NewCA("fake CA", time.Hour)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	id := fmt.Sprintf("srv-%d", len(f.servers)+1)
	s := &fakeServer{id: id, slug: spec.Boot.Slug, boot: spec.Boot, ca: ca, ref: spec.Boot.Ref, failed: f.bootFails}
	f.servers[id] = s
	f.byHost[ip] = s
	f.calls = append(f.calls, "create-server")
	f.mu.Unlock()
	if !s.failed {
		f.start(s)
	}
	return map[string]string{"server": id, "firewall": "fw-" + id}, nil
}

func (f *fakeCloud) server(res map[string]string) (*fakeServer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.servers[res["server"]]
	if !ok {
		return nil, errors.New("no such server")
	}
	return s, nil
}

func (f *fakeCloud) PowerOff(ctx context.Context, res map[string]string) error {
	f.record("power-off")
	s, err := f.server(res)
	if err != nil {
		return err
	}
	if s.cancel != nil {
		s.cancel()
	}
	s.on = false
	return nil
}

func (f *fakeCloud) PowerOn(ctx context.Context, res map[string]string) error {
	f.record("power-on")
	s, err := f.server(res)
	if err != nil {
		return err
	}
	f.start(s)
	return nil
}

func (f *fakeCloud) Snapshot(ctx context.Context, res map[string]string, name string) (string, error) {
	f.record("snapshot")
	s, err := f.server(res)
	if err != nil {
		return "", err
	}
	if s.on {
		return "", errors.New("snapshot of a running server")
	}
	f.mu.Lock()
	f.snaps = append(f.snaps, name)
	f.mu.Unlock()
	return "snap-" + s.id, nil
}

func (f *fakeCloud) Destroy(ctx context.Context, res map[string]string) error {
	f.record("destroy")
	f.mu.Lock()
	defer f.mu.Unlock()
	if s, ok := f.servers[res["server"]]; ok {
		if s.cancel != nil {
			s.cancel()
		}
		delete(f.servers, res["server"])
	}
	return nil
}

func (f *fakeCloud) ReleaseIP(ctx context.Context, ip string) error {
	f.record("release-ip")
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.ips, ip)
	delete(f.byHost, ip)
	return nil
}

func (f *fakeCloud) Connect(ctx context.Context, t *Tenant, sec *Secrets) (Host, error) {
	f.mu.Lock()
	s, ok := f.byHost[t.PublicHost]
	f.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("%w: no server at %s", errNotReady, t.PublicHost)
	}
	// The host key the tenant pins must be the one installed at boot.
	_, pub, err := hostKeyFromSeed(sec.HostKey)
	if err != nil || pub != t.HostKey {
		return nil, errors.New("host key mismatch")
	}
	return &fakeHost{f: f, s: s}, nil
}

func (f *fakeCloud) urlOf(t *Tenant) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if s, ok := f.byHost[t.PublicHost]; ok {
		return s.url
	}
	return t.URL()
}

type fakeHost struct {
	f *fakeCloud
	s *fakeServer
}

func (h *fakeHost) Close() error { return nil }

func (h *fakeHost) Provisioned(ctx context.Context) (bool, error) {
	if h.s.failed {
		return false, errors.New("the boot script failed:\nE: Unable to locate package docker.io")
	}
	return h.s.on, nil
}

func (h *fakeHost) CACert(ctx context.Context) ([]byte, error) {
	return pki.EncodeCertPEM(h.s.ca.Cert), nil
}

func (h *fakeHost) Upgrade(ctx context.Context, ref string) (string, error) {
	h.f.record("upgrade " + ref)
	if ref == "broken" {
		return "==> Rolling back to the previous code\nupgrade: upgrade failed; the previous version runs again", errors.New("exit status 1")
	}
	h.s.ref = ref
	return "==> Upgraded", nil
}

func (h *fakeHost) InstallServerKeys(ctx context.Context, files map[string][]byte) error {
	h.f.record("install-keys")
	h.s.cancel()
	h.s.boot.ServerKeys = files
	h.f.start(h.s)
	return nil
}
