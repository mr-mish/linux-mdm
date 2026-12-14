package control

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/template"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/mr-mish/linux-mdm/internal/keys"
	"github.com/mr-mish/linux-mdm/internal/signing"
)

// BootConfig is what a new tenant server needs at first boot.
type BootConfig struct {
	Slug       string
	RepoURL    string
	Ref        string
	PublicHost string
	AdminToken string
	DBPassword string
	// ServerKeys are the files of deploy/keys/server: the signing key,
	// its certificate and the root public key. Never the root key.
	ServerKeys map[string][]byte
	// HostKey is the SSH host key (OpenSSH PEM) the server uses, so the
	// control plane can verify it on first connect.
	HostKey []byte
	// AuthorizedKey is the control plane's SSH public key.
	AuthorizedKey string
}

// IssueServerKeys makes a signing key for a tenant, certified by its
// root key (and ML-DSA-87 root, if any), and returns the files of
// deploy/keys/server.
func IssueServerKeys(root ed25519.PrivateKey, pqRoot *mldsa.PrivateKey, tenant string, validFor time.Duration) (map[string][]byte, *signing.Cert, error) {
	dir, err := os.MkdirTemp("", "mdm-control-keys-")
	if err != nil {
		return nil, nil, err
	}
	defer os.RemoveAll(dir)
	cert, err := keys.IssueSigningKey(root, pqRoot, tenant, dir, validFor)
	if err != nil {
		return nil, nil, err
	}
	files := map[string][]byte{}
	for _, name := range keys.ServerFiles(pqRoot != nil) {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, nil, err
		}
		files[name] = b
	}
	return files, cert, nil
}

// hostKeyFromSeed returns the OpenSSH private key (PEM) and the public
// key line for an ed25519 SSH host key.
func hostKeyFromSeed(seed []byte) (privPEM []byte, pub string, err error) {
	priv := ed25519.NewKeyFromSeed(seed)
	blk, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		return nil, "", err
	}
	sp, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		return nil, "", err
	}
	return pem.EncodeToMemory(blk), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp))), nil
}

// RepoDir is where the boot script checks out the repository.
const RepoDir = "/opt/linux-mdm"

// maxUserData is DigitalOcean's cloud-init user-data limit.
const maxUserData = 64 << 10

// BootScript renders the first-boot script (cloud-init user data). It
// installs Docker, checks out the repository at the tenant's ref, writes
// deploy/.env and deploy/keys/server, checks them the way
// scripts/upgrade-server.sh does, and starts the stack. Progress goes to
// /var/log/mdm-provision.log; /var/lib/mdm-provisioned marks success.
func BootScript(c *BootConfig) (string, error) {
	for name, v := range map[string]string{"slug": c.Slug, "repo": c.RepoURL, "ref": c.Ref, "public host": c.PublicHost, "admin token": c.AdminToken, "db password": c.DBPassword, "authorized key": c.AuthorizedKey} {
		if strings.TrimSpace(v) == "" {
			return "", fmt.Errorf("boot config: %s is empty", name)
		}
	}
	if err := checkPublicHost(c.PublicHost); err != nil {
		return "", err
	}
	if len(c.AdminToken) < 32 {
		return "", fmt.Errorf("boot config: admin token is too short")
	}
	for _, s := range []string{c.Ref, c.RepoURL} {
		if strings.ContainsAny(s, "'\"`$\\ \n") {
			return "", fmt.Errorf("boot config: %q has characters that aren't allowed", s)
		}
	}
	type file struct{ Name, B64 string }
	var files []file
	for name, b := range c.ServerKeys {
		files = append(files, file{name, base64.StdEncoding.EncodeToString(b)})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
	want := keys.ServerFiles(len(files) > 3)
	if len(files) != len(want) {
		return "", fmt.Errorf("boot config: want %d server key files, have %d", len(want), len(files))
	}
	for _, n := range want {
		if c.ServerKeys[n] == nil {
			return "", fmt.Errorf("boot config: server key file %s is missing", n)
		}
	}
	env := fmt.Sprintf("MDM_PUBLIC_HOST=%s\nMDM_ADMIN_TOKEN=%s\nMDM_DB_PASSWORD=%s\n", c.PublicHost, c.AdminToken, c.DBPassword)
	var buf bytes.Buffer
	err := bootTmpl.Execute(&buf, map[string]any{
		"Slug":          c.Slug,
		"Repo":          c.RepoURL,
		"Ref":           c.Ref,
		"Dir":           RepoDir,
		"Env":           base64.StdEncoding.EncodeToString([]byte(env)),
		"Files":         files,
		"HostKey":       base64.StdEncoding.EncodeToString(c.HostKey),
		"AuthorizedKey": c.AuthorizedKey,
	})
	if err != nil {
		return "", err
	}
	// DigitalOcean (and most clouds) cap user data at 64 KiB.
	if buf.Len() > maxUserData {
		return "", fmt.Errorf("boot config: the first-boot script is %d bytes, over the %d-byte user-data limit", buf.Len(), maxUserData)
	}
	return buf.String(), nil
}

// checkPublicHost refuses addresses devices can't reach. A localhost or
// empty MDM_PUBLIC_HOST has broken upgrades before.
func checkPublicHost(h string) error {
	switch {
	case h == "", h == "localhost", strings.HasPrefix(h, "127."), h == "::1", h == "0.0.0.0":
		return fmt.Errorf("public host %q: devices can't reach that address", h)
	}
	return nil
}

var bootTmpl = template.Must(template.New("boot").Parse(`#!/bin/bash
# linux-mdm tenant {{.Slug}}: first boot. Written by mdm-control.
set -euo pipefail
exec >>/var/log/mdm-provision.log 2>&1
echo "== $(date -u +%FT%TZ) provisioning tenant {{.Slug}}"
trap 'echo "== FAILED at line $LINENO"; touch /var/lib/mdm-provision-failed' ERR

# SSH: the host key mdm-control generated (so it can verify this server),
# its client key, and no password logins.
echo '{{.HostKey}}' | base64 -d >/etc/ssh/ssh_host_ed25519_key
chmod 600 /etc/ssh/ssh_host_ed25519_key
ssh-keygen -y -f /etc/ssh/ssh_host_ed25519_key >/etc/ssh/ssh_host_ed25519_key.pub
install -d -m 700 /root/.ssh
echo '{{.AuthorizedKey}}' >>/root/.ssh/authorized_keys
chmod 600 /root/.ssh/authorized_keys
printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\n' >/etc/ssh/sshd_config.d/10-mdm.conf
systemctl restart ssh || systemctl restart sshd

echo "== installing Docker"
export DEBIAN_FRONTEND=noninteractive
for i in 1 2 3 4 5; do apt-get update -q && break || sleep 10; done
apt-get install -y -q docker.io docker-compose-v2 git curl openssl
systemctl enable --now docker

echo "== checking out {{.Repo}} at {{.Ref}}"
if [ ! -d {{.Dir}}/.git ]; then git clone -q '{{.Repo}}' {{.Dir}}; fi
cd {{.Dir}}
git fetch -q origin '{{.Ref}}' 2>/dev/null || git fetch -q origin
git checkout -q --detach '{{.Ref}}' 2>/dev/null || git checkout -q --detach FETCH_HEAD

echo "== writing deploy/.env and deploy/keys/server"
umask 077
echo '{{.Env}}' | base64 -d >deploy/.env
install -d -m 700 deploy/keys/server
{{range .Files}}echo '{{.B64}}' | base64 -d >deploy/keys/server/{{.Name}}
{{end}}chown -R 65532:65532 deploy/keys/server
umask 022

# Same checks as scripts/upgrade-server.sh: never start on a placeholder.
. deploy/.env
case "${MDM_PUBLIC_HOST:-}" in ""|localhost|127.*|::1) echo "MDM_PUBLIC_HOST is not usable: '${MDM_PUBLIC_HOST:-}'"; false ;; esac
[ "${#MDM_ADMIN_TOKEN}" -ge 32 ] || { echo "MDM_ADMIN_TOKEN is too short"; false; }

echo "== building and starting the stack"
docker compose -f deploy/docker-compose.yml up -d --build

for i in $(seq 1 120); do
	if curl -fsk https://localhost:8443/healthz >/dev/null; then
		touch /var/lib/mdm-provisioned
		echo "== $(date -u +%FT%TZ) tenant {{.Slug}} is up"
		exit 0
	fi
	sleep 5
done
echo "== the server did not answer /healthz"
docker compose -f deploy/docker-compose.yml logs --tail 50 server || true
false
`))
