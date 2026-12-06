package control

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// sshServer is a tiny SSH server that answers commands with canned
// output, keyed by a substring of the command.
func sshServer(t *testing.T, hostSeed []byte, client ssh.PublicKey, replies map[string]string) string {
	t.Helper()
	hostPEM, _, err := hostKeyFromSeed(hostSeed)
	if err != nil {
		t.Fatal(err)
	}
	hk, err := ssh.ParsePrivateKey(hostPEM)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(c ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if c.User() == "root" && bytes.Equal(k.Marshal(), client.Marshal()) {
			return nil, nil
		}
		return nil, errors.New("denied")
	}}
	cfg.AddHostKey(hk)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					ch, creqs, _ := nc.Accept()
					go func() {
						for r := range creqs {
							if r.Type != "exec" {
								r.Reply(false, nil)
								continue
							}
							r.Reply(true, nil)
							cmd := string(r.Payload[4:])
							out, code := "unknown command", uint32(127)
							for k, v := range replies {
								if strings.Contains(cmd, k) {
									out, code = v, 0
								}
							}
							ch.Write([]byte(out))
							st := make([]byte, 4)
							binary.BigEndian.PutUint32(st, code)
							ch.SendRequest("exit-status", false, st)
							ch.Close()
						}
					}()
				}
			}()
		}
	}()
	return ln.Addr().String()
}

func TestSSHHost(t *testing.T) {
	signer, err := LoadOrCreateClientKey(t.TempDir() + "/id")
	if err != nil {
		t.Fatal(err)
	}
	seed := randomSeed()
	_, hostPub, _ := hostKeyFromSeed(seed)
	addr := sshServer(t, seed, signer.PublicKey(), map[string]string{
		"mdm-provision-failed": "READY\n",
		"/ca.crt":              "-----BEGIN CERTIFICATE-----\n",
		"upgrade-server.sh":    "==> Upgraded 0.9.0 -> 0.10.0\n",
	})
	host, port, _ := net.SplitHostPort(addr)
	c := &SSHConnector{Signer: signer, Port: port}
	ctx := context.Background()
	tn := &Tenant{Slug: "acme", PublicHost: host, HostKey: hostPub}

	h, err := c.Connect(ctx, tn, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if ok, err := h.Provisioned(ctx); !ok || err != nil {
		t.Fatalf("provisioned: %v %v", ok, err)
	}
	if b, err := h.CACert(ctx); err != nil || !strings.HasPrefix(string(b), "-----BEGIN") {
		t.Fatalf("ca: %v %q", err, b)
	}
	if out, err := h.Upgrade(ctx, "v0.10.0"); err != nil || !strings.Contains(out, "Upgraded") {
		t.Fatalf("upgrade: %v %q", err, out)
	}
	if _, err := h.Upgrade(ctx, "x; rm -rf /"); err == nil {
		t.Fatal("bad ref accepted")
	}

	// A server presenting another host key is refused.
	_, otherPub, _ := hostKeyFromSeed(randomSeed())
	if _, err := c.Connect(ctx, &Tenant{PublicHost: host, HostKey: otherPub}, nil); err == nil {
		t.Fatal("connected to a server with the wrong host key")
	}
}

func TestSSHHostReportsBootFailure(t *testing.T) {
	signer, _ := LoadOrCreateClientKey(t.TempDir() + "/id")
	seed := randomSeed()
	_, hostPub, _ := hostKeyFromSeed(seed)
	addr := sshServer(t, seed, signer.PublicKey(), map[string]string{
		"mdm-provision-failed": "FAILED\n== installing Docker\nE: Unable to locate package docker-compose-v2\n",
	})
	host, port, _ := net.SplitHostPort(addr)
	h, err := (&SSHConnector{Signer: signer, Port: port}).Connect(context.Background(), &Tenant{PublicHost: host, HostKey: hostPub}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ok, err := h.Provisioned(context.Background())
	if ok || err == nil || !strings.Contains(err.Error(), "docker-compose-v2") || errors.Is(err, errNotReady) {
		t.Fatalf("%v %v", ok, err)
	}
}
