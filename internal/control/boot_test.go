package control

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mr-mish/linux-mdm/internal/signing"
)

func testBoot(t *testing.T) *BootConfig {
	t.Helper()
	root, _ := signing.GenerateKey()
	pqRoot, _ := signing.GeneratePQKey()
	files, _, err := IssueServerKeys(root, pqRoot, "acme", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	hostPEM, _, err := hostKeyFromSeed(randomSeed())
	if err != nil {
		t.Fatal(err)
	}
	return &BootConfig{
		Slug: "acme", RepoURL: "https://github.com/mr-mish/linux-mdm", Ref: "v0.10.0", PublicHost: "203.0.113.7",
		AdminToken: randomHex(32), DBPassword: randomHex(24), ServerKeys: files, HostKey: hostPEM,
		AuthorizedKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ0zLv1n5d8xT3T0lYk1qV3bJj3U5z4b6fJ2mCq6hQ9C mdm-control",
	}
}

func TestBootScript(t *testing.T) {
	c := testBoot(t)
	s, err := BootScript(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("boot script with ML-DSA-87 keys: %d bytes (limit %d)", len(s), maxUserData)
	for _, want := range []string{"#!/bin/bash", "git clone -q 'https://github.com/mr-mish/linux-mdm' /opt/linux-mdm", "--detach 'v0.10.0'", "chown -R 65532:65532 deploy/keys/server", "docker compose -f deploy/docker-compose.yml up -d --build", "/var/lib/mdm-provisioned", "PasswordAuthentication no"} {
		if !strings.Contains(s, want) {
			t.Errorf("boot script lacks %q", want)
		}
	}
	// Secrets are base64-wrapped, never spliced in raw.
	if strings.Contains(s, c.AdminToken) {
		t.Error("admin token appears unencoded")
	}
	if bash, err := exec.LookPath("bash"); err == nil {
		p := filepath.Join(t.TempDir(), "boot.sh")
		os.WriteFile(p, []byte(s), 0o600)
		if out, err := exec.Command(bash, "-n", p).CombinedOutput(); err != nil {
			t.Fatalf("bash -n: %v\n%s", err, out)
		}
	}
}

func TestBootScriptRefusesBadSettings(t *testing.T) {
	for name, mod := range map[string]func(*BootConfig){
		"localhost":     func(c *BootConfig) { c.PublicHost = "localhost" },
		"loopback":      func(c *BootConfig) { c.PublicHost = "127.0.0.1" },
		"empty host":    func(c *BootConfig) { c.PublicHost = "" },
		"short token":   func(c *BootConfig) { c.AdminToken = "changeme" },
		"no db pass":    func(c *BootConfig) { c.DBPassword = "" },
		"quote in ref":  func(c *BootConfig) { c.Ref = "main'; rm -rf /" },
		"missing keys":  func(c *BootConfig) { delete(c.ServerKeys, "signing.key") },
		"no client key": func(c *BootConfig) { c.AuthorizedKey = "" },
	} {
		c := testBoot(t)
		mod(c)
		if _, err := BootScript(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
