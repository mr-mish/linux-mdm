package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// DigitalOcean creates tenant servers as droplets (API v2).
type DigitalOcean struct {
	Token string
	// SSHKey is the control plane's key; it is registered with the
	// account so droplets get it (and DigitalOcean emails no root
	// password).
	SSHKey ssh.PublicKey
	// Image defaults to ubuntu-24-04-x64.
	Image string
	// BaseURL defaults to https://api.digitalocean.com (tests override it).
	BaseURL string
	HTTP    *http.Client
	// Poll is how often to check on actions; defaults to 5s.
	Poll time.Duration
}

func (d *DigitalOcean) Name() string { return "digitalocean" }

type doError struct {
	Status  int
	ID      string `json:"id"`
	Message string `json:"message"`
}

func (e *doError) Error() string {
	return fmt.Sprintf("digitalocean: %d %s: %s", e.Status, e.ID, e.Message)
}

func isNotFound(err error) bool {
	var de *doError
	return errors.As(err, &de) && de.Status == http.StatusNotFound
}

func (d *DigitalOcean) call(ctx context.Context, method, path string, body, out any) error {
	base := d.BaseURL
	if base == "" {
		base = "https://api.digitalocean.com"
	}
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, r)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+d.Token)
	req.Header.Set("Content-Type", "application/json")
	c := d.HTTP
	if c == nil {
		c = &http.Client{Timeout: 60 * time.Second}
	}
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("digitalocean: %w", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode >= 300 {
		e := &doError{Status: resp.StatusCode}
		json.Unmarshal(b, e)
		return e
	}
	if out != nil && len(b) > 0 {
		return json.Unmarshal(b, out)
	}
	return nil
}

func (d *DigitalOcean) poll() time.Duration {
	if d.Poll > 0 {
		return d.Poll
	}
	return 5 * time.Second
}

// Check verifies the token, region and size.
func (d *DigitalOcean) Check(ctx context.Context, region, size string) error {
	var acct struct {
		Account struct {
			Status        string `json:"status"`
			DropletLimit  int    `json:"droplet_limit"`
			ReservedLimit int    `json:"reserved_ip_limit"`
		} `json:"account"`
	}
	if err := d.call(ctx, "GET", "/v2/account", nil, &acct); err != nil {
		return fmt.Errorf("checking the DigitalOcean token: %w", err)
	}
	if acct.Account.Status != "" && acct.Account.Status != "active" {
		return fmt.Errorf("the DigitalOcean account is %s", acct.Account.Status)
	}
	var sizes struct {
		Sizes []struct {
			Slug      string   `json:"slug"`
			Available bool     `json:"available"`
			Regions   []string `json:"regions"`
			Monthly   float64  `json:"price_monthly"`
		} `json:"sizes"`
	}
	if err := d.call(ctx, "GET", "/v2/sizes?per_page=200", nil, &sizes); err != nil {
		return err
	}
	for _, s := range sizes.Sizes {
		if s.Slug != size {
			continue
		}
		if !s.Available {
			return fmt.Errorf("size %s is not available", size)
		}
		for _, r := range s.Regions {
			if r == region {
				return nil
			}
		}
		return fmt.Errorf("size %s is not offered in region %s (it is in: %s)", size, region, strings.Join(s.Regions, ", "))
	}
	return fmt.Errorf("unknown size %s", size)
}

func (d *DigitalOcean) ReserveIP(ctx context.Context, region string) (string, error) {
	var out struct {
		ReservedIP struct {
			IP string `json:"ip"`
		} `json:"reserved_ip"`
	}
	if err := d.call(ctx, "POST", "/v2/reserved_ips", map[string]string{"region": region}, &out); err != nil {
		return "", fmt.Errorf("reserving an IP: %w", err)
	}
	if out.ReservedIP.IP == "" {
		return "", errors.New("digitalocean returned no reserved IP")
	}
	return out.ReservedIP.IP, nil
}

// ensureSSHKey registers the control plane key with the account, once.
func (d *DigitalOcean) ensureSSHKey(ctx context.Context) (int, error) {
	if d.SSHKey == nil {
		return 0, errors.New("no SSH key configured")
	}
	type key struct {
		SSHKey struct {
			ID int `json:"id"`
		} `json:"ssh_key"`
	}
	var k key
	fp := ssh.FingerprintLegacyMD5(d.SSHKey)
	err := d.call(ctx, "GET", "/v2/account/keys/"+fp, nil, &k)
	if err == nil {
		return k.SSHKey.ID, nil
	}
	if !isNotFound(err) {
		return 0, err
	}
	pub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(d.SSHKey)))
	if err := d.call(ctx, "POST", "/v2/account/keys", map[string]string{"name": "mdm-control", "public_key": pub}, &k); err != nil {
		return 0, fmt.Errorf("registering the SSH key: %w", err)
	}
	return k.SSHKey.ID, nil
}

type doDroplet struct {
	ID     int    `json:"id"`
	Status string `json:"status"`
}

func (d *DigitalOcean) CreateServer(ctx context.Context, spec ServerSpec, ip string) (map[string]string, error) {
	keyID, err := d.ensureSSHKey(ctx)
	if err != nil {
		return nil, err
	}
	image := d.Image
	if image == "" {
		image = "ubuntu-24-04-x64"
	}
	var created struct {
		Droplet doDroplet `json:"droplet"`
	}
	err = d.call(ctx, "POST", "/v2/droplets", map[string]any{
		"name":       spec.Name,
		"region":     spec.Region,
		"size":       spec.Size,
		"image":      image,
		"ssh_keys":   []int{keyID},
		"user_data":  spec.UserData,
		"tags":       spec.Tags,
		"monitoring": true,
		"ipv6":       false,
	}, &created)
	if err != nil {
		return nil, fmt.Errorf("creating the droplet: %w", err)
	}
	id := strconv.Itoa(created.Droplet.ID)
	res := map[string]string{"server": id}

	// Firewall first, so the droplet is never open on ports we don't use.
	ssh := spec.AdminSources
	if len(ssh) == 0 {
		ssh = []string{"0.0.0.0/0", "::/0"}
	}
	all := []string{"0.0.0.0/0", "::/0"}
	var fw struct {
		Firewall struct {
			ID string `json:"id"`
		} `json:"firewall"`
	}
	err = d.call(ctx, "POST", "/v2/firewalls", map[string]any{
		"name": spec.Name,
		"inbound_rules": []map[string]any{
			{"protocol": "tcp", "ports": "8443", "sources": map[string]any{"addresses": all}},
			{"protocol": "tcp", "ports": "22", "sources": map[string]any{"addresses": ssh}},
		},
		"outbound_rules": []map[string]any{
			{"protocol": "tcp", "ports": "all", "destinations": map[string]any{"addresses": all}},
			{"protocol": "udp", "ports": "all", "destinations": map[string]any{"addresses": all}},
			{"protocol": "icmp", "destinations": map[string]any{"addresses": all}},
		},
		"droplet_ids": []int{created.Droplet.ID},
	}, &fw)
	if err != nil {
		return res, fmt.Errorf("creating the firewall: %w", err)
	}
	res["firewall"] = fw.Firewall.ID

	// A reserved IP can only be assigned once the droplet is active.
	if err := d.waitDroplet(ctx, id, "active"); err != nil {
		return res, err
	}
	var act struct {
		Action doAction `json:"action"`
	}
	if err := d.call(ctx, "POST", "/v2/reserved_ips/"+ip+"/actions", map[string]any{"type": "assign", "droplet_id": created.Droplet.ID}, &act); err != nil {
		return res, fmt.Errorf("assigning the reserved IP: %w", err)
	}
	if err := d.waitAction(ctx, act.Action.ID); err != nil {
		return res, fmt.Errorf("assigning the reserved IP: %w", err)
	}
	return res, nil
}

type doAction struct {
	ID     int    `json:"id"`
	Status string `json:"status"`
	Type   string `json:"type"`
}

func (d *DigitalOcean) waitAction(ctx context.Context, id int) error {
	for {
		var a struct {
			Action doAction `json:"action"`
		}
		if err := d.call(ctx, "GET", "/v2/actions/"+strconv.Itoa(id), nil, &a); err != nil {
			return err
		}
		switch a.Action.Status {
		case "completed":
			return nil
		case "errored":
			return fmt.Errorf("digitalocean action %s (%d) failed", a.Action.Type, id)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(d.poll()):
		}
	}
}

func (d *DigitalOcean) waitDroplet(ctx context.Context, id, status string) error {
	for {
		var g struct {
			Droplet doDroplet `json:"droplet"`
		}
		if err := d.call(ctx, "GET", "/v2/droplets/"+id, nil, &g); err != nil {
			return err
		}
		if g.Droplet.Status == status {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("droplet %s did not become %s: %w", id, status, ctx.Err())
		case <-time.After(d.poll()):
		}
	}
}

func (d *DigitalOcean) dropletAction(ctx context.Context, res map[string]string, body map[string]any) (int, error) {
	id := res["server"]
	if id == "" {
		return 0, errors.New("tenant has no server")
	}
	var act struct {
		Action doAction `json:"action"`
	}
	if err := d.call(ctx, "POST", "/v2/droplets/"+id+"/actions", body, &act); err != nil {
		return 0, err
	}
	return act.Action.ID, d.waitAction(ctx, act.Action.ID)
}

func (d *DigitalOcean) PowerOff(ctx context.Context, res map[string]string) error {
	// shutdown is a clean ACPI shutdown; power_off if it doesn't finish.
	sctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	if _, err := d.dropletAction(sctx, res, map[string]any{"type": "shutdown"}); err == nil {
		return nil
	}
	_, err := d.dropletAction(ctx, res, map[string]any{"type": "power_off"})
	return err
}

func (d *DigitalOcean) PowerOn(ctx context.Context, res map[string]string) error {
	_, err := d.dropletAction(ctx, res, map[string]any{"type": "power_on"})
	return err
}

func (d *DigitalOcean) Snapshot(ctx context.Context, res map[string]string, name string) (string, error) {
	if _, err := d.dropletAction(ctx, res, map[string]any{"type": "snapshot", "name": name}); err != nil {
		return "", fmt.Errorf("snapshot: %w", err)
	}
	var snaps struct {
		Snapshots []struct {
			ID   int    `json:"id"`
			Name string `json:"name"`
		} `json:"snapshots"`
	}
	if err := d.call(ctx, "GET", "/v2/droplets/"+res["server"]+"/snapshots?per_page=200", nil, &snaps); err != nil {
		return "", err
	}
	for _, s := range snaps.Snapshots {
		if s.Name == name {
			return strconv.Itoa(s.ID), nil
		}
	}
	return "", fmt.Errorf("snapshot %s not found after it was taken", name)
}

func (d *DigitalOcean) Destroy(ctx context.Context, res map[string]string) error {
	if id := res["firewall"]; id != "" {
		if err := d.call(ctx, "DELETE", "/v2/firewalls/"+id, nil, nil); err != nil && !isNotFound(err) {
			return fmt.Errorf("deleting the firewall: %w", err)
		}
	}
	if id := res["server"]; id != "" {
		if err := d.call(ctx, "DELETE", "/v2/droplets/"+id, nil, nil); err != nil && !isNotFound(err) {
			return fmt.Errorf("deleting the droplet: %w", err)
		}
	}
	return nil
}

func (d *DigitalOcean) ReleaseIP(ctx context.Context, ip string) error {
	if ip == "" {
		return nil
	}
	// The IP stays assigned for a moment after its droplet is deleted.
	var err error
	for i := 0; i < 12; i++ {
		err = d.call(ctx, "DELETE", "/v2/reserved_ips/"+ip, nil, nil)
		if err == nil || isNotFound(err) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(d.poll()):
		}
	}
	return fmt.Errorf("releasing the reserved IP %s: %w", ip, err)
}
