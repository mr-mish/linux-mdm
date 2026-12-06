package control

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// doFake is a minimal DigitalOcean API.
type doFake struct {
	mu       sync.Mutex
	calls    []string
	bodies   map[string]map[string]any
	droplet  string // status
	deleted  map[string]bool
	keyKnown bool
}

func (f *doFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer dop_v1_test" {
		w.WriteHeader(401)
		w.Write([]byte(`{"id":"unauthorized","message":"Unable to authenticate you"}`))
		return
	}
	call := r.Method + " " + r.URL.Path
	f.calls = append(f.calls, call)
	var body map[string]any
	json.NewDecoder(r.Body).Decode(&body)
	f.bodies[call] = body
	reply := func(code int, s string) { w.WriteHeader(code); w.Write([]byte(s)) }
	switch {
	case call == "GET /v2/account":
		reply(200, `{"account":{"status":"active"}}`)
	case call == "GET /v2/sizes":
		reply(200, `{"sizes":[{"slug":"s-1vcpu-2gb","available":true,"regions":["fra1","nyc3"]}]}`)
	case call == "POST /v2/reserved_ips":
		reply(202, `{"reserved_ip":{"ip":"203.0.113.9"}}`)
	case strings.HasPrefix(call, "GET /v2/account/keys/"):
		if f.keyKnown {
			reply(200, `{"ssh_key":{"id":77}}`)
		} else {
			reply(404, `{"id":"not_found","message":"The resource you were accessing could not be found."}`)
		}
	case call == "POST /v2/account/keys":
		f.keyKnown = true
		reply(201, `{"ssh_key":{"id":77}}`)
	case call == "POST /v2/droplets":
		f.droplet = "new"
		reply(202, `{"droplet":{"id":4242,"status":"new"}}`)
	case call == "POST /v2/firewalls":
		reply(202, `{"firewall":{"id":"fw-1"}}`)
	case call == "GET /v2/droplets/4242":
		// Active on the second look.
		s := f.droplet
		f.droplet = "active"
		reply(200, `{"droplet":{"id":4242,"status":"`+s+`"}}`)
	case call == "POST /v2/reserved_ips/203.0.113.9/actions", call == "POST /v2/droplets/4242/actions":
		reply(201, `{"action":{"id":9,"status":"in-progress","type":"x"}}`)
	case call == "GET /v2/actions/9":
		reply(200, `{"action":{"id":9,"status":"completed"}}`)
	case call == "GET /v2/droplets/4242/snapshots":
		reply(200, `{"snapshots":[{"id":555,"name":"`+f.bodies["POST /v2/droplets/4242/actions"]["name"].(string)+`"}]}`)
	case r.Method == "DELETE":
		if f.deleted[r.URL.Path] {
			reply(404, `{"id":"not_found","message":"gone"}`)
			return
		}
		f.deleted[r.URL.Path] = true
		w.WriteHeader(204)
	default:
		reply(404, `{"id":"not_found","message":"no route `+call+`"}`)
	}
}

func TestDigitalOcean(t *testing.T) {
	f := &doFake{bodies: map[string]map[string]any{}, deleted: map[string]bool{}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	signer, err := LoadOrCreateClientKey(t.TempDir() + "/id")
	if err != nil {
		t.Fatal(err)
	}
	d := &DigitalOcean{Token: "dop_v1_test", SSHKey: signer.PublicKey(), BaseURL: srv.URL, Poll: time.Millisecond}
	ctx := context.Background()

	if err := d.Check(ctx, "fra1", "s-1vcpu-2gb"); err != nil {
		t.Fatal(err)
	}
	if err := d.Check(ctx, "sgp1", "s-1vcpu-2gb"); err == nil || !strings.Contains(err.Error(), "fra1, nyc3") {
		t.Fatalf("wrong region: %v", err)
	}
	if err := d.Check(ctx, "fra1", "s-99"); err == nil {
		t.Fatal("unknown size accepted")
	}
	if err := (&DigitalOcean{Token: "bad", BaseURL: srv.URL}).Check(ctx, "fra1", "s-1vcpu-2gb"); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("bad token: %v", err)
	}

	ip, err := d.ReserveIP(ctx, "fra1")
	if err != nil || ip != "203.0.113.9" {
		t.Fatalf("reserve: %v %s", err, ip)
	}
	res, err := d.CreateServer(ctx, ServerSpec{Name: "mdm-acme", Region: "fra1", Size: "s-1vcpu-2gb", UserData: "#!/bin/bash\n", Tags: []string{"linux-mdm"}, AdminSources: []string{"198.51.100.4/32"}}, ip)
	if err != nil {
		t.Fatal(err)
	}
	if res["server"] != "4242" || res["firewall"] != "fw-1" {
		t.Fatalf("resources %v", res)
	}
	dr := f.bodies["POST /v2/droplets"]
	if dr["image"] != "ubuntu-24-04-x64" || dr["user_data"] != "#!/bin/bash\n" || dr["ssh_keys"].([]any)[0].(float64) != 77 {
		t.Fatalf("droplet request %v", dr)
	}
	fw, _ := json.Marshal(f.bodies["POST /v2/firewalls"])
	if !strings.Contains(string(fw), `"ports":"8443"`) || !strings.Contains(string(fw), `"ports":"22","protocol":"tcp","sources":{"addresses":["198.51.100.4/32"]}`) || !strings.Contains(string(fw), `"droplet_ids":[4242]`) {
		t.Fatalf("firewall request %s", fw)
	}
	if a := f.bodies["POST /v2/reserved_ips/203.0.113.9/actions"]; a["type"] != "assign" || a["droplet_id"].(float64) != 4242 {
		t.Fatalf("assign %v", a)
	}
	// The reserved IP is assigned only after the droplet is active.
	order := strings.Join(f.calls, "|")
	if strings.Index(order, "GET /v2/droplets/4242") > strings.Index(order, "POST /v2/reserved_ips/203.0.113.9/actions") {
		t.Fatalf("assigned before active: %s", order)
	}

	if err := d.PowerOff(ctx, res); err != nil {
		t.Fatal(err)
	}
	id, err := d.Snapshot(ctx, res, "mdm-acme-final")
	if err != nil || id != "555" {
		t.Fatalf("snapshot %v %s", err, id)
	}
	if err := d.Destroy(ctx, res); err != nil {
		t.Fatal(err)
	}
	// Destroying again (half-cleaned tenant) is fine.
	if err := d.Destroy(ctx, res); err != nil {
		t.Fatal(err)
	}
	if err := d.ReleaseIP(ctx, ip); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/v2/firewalls/fw-1", "/v2/droplets/4242", "/v2/reserved_ips/203.0.113.9"} {
		if !f.deleted[p] {
			t.Errorf("%s not deleted", p)
		}
	}

	// The SSH key is registered once and reused.
	f.calls = nil
	d.ensureSSHKey(ctx)
	if strings.Contains(strings.Join(f.calls, "|"), "POST /v2/account/keys") {
		t.Fatal("key registered twice")
	}
	_ = ssh.FingerprintLegacyMD5
}
