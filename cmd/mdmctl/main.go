// Command mdmctl is the linux-mdm admin command-line tool.
package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/mr-mish/linux-mdm/internal/keys"
	"github.com/mr-mish/linux-mdm/internal/pki"
	"github.com/mr-mish/linux-mdm/internal/server"
	"github.com/mr-mish/linux-mdm/internal/signing"
	"github.com/mr-mish/linux-mdm/internal/store"
)

const usageText = `usage: mdmctl <command> [flags]

key management (offline):
  keys init    --out DIR [--tenant default] [--valid-days 90] [--classical-only]
               create ed25519 + ML-DSA-87 root keys (DIR/root) and signing keys (DIR/server)
  keys rotate  --root DIR/root/root.key --server-dir DIR/server [--tenant default] [--valid-days 90]
               issue a new signing key; devices keep working without re-enrolling
  keys pq-init --root DIR/root/root.key --server-dir DIR/server [--tenant default] [--valid-days 90]
               add an ML-DSA-87 root to an ed25519-only tenant; devices pin it without re-enrolling

server admin (uses MDM_SERVER, MDM_ADMIN_TOKEN, MDM_CA_FILE):
  token create [--label NAME] [--ttl-hours 24]   print an enrollment string
  devices list
  devices show DEVICE_ID                         declarations and inventory
  devices revoke DEVICE_ID
  devices action DEVICE_ID lock|reenroll|retire|update_agent|lost_mode|clear_lost_mode  queue a remote action [--wait]
  devices commands DEVICE_ID                     remote actions and their results
  agents versions                                server and agent versions, devices per agent version
  agents update DEVICE_ID|--all                  update agents to the version the server ships
  agents auto-update on|off                      agents update themselves when they connect (default on)
  profile apply -f FILE.yaml                     create or update a profile (and assign it, if the file has assign_to)
  profile export NAME                            print a profile as YAML
  profile assign NAME [--all] [--group NAME ...] [--device ID ...]
               [--exclude-group NAME ...] [--exclude-device ID ...]
                                                 set who gets a profile
  profile unassign NAME
  profile list
  profile delete NAME
  catalog list                                   every restriction domain and its settings
  group list
  group show NAME                                criteria and members
  group apply -f FILE.yaml                       create or update a static or smart group
  group delete NAME
  attribute list                                 extension attributes
  attribute apply -f FILE.yaml                   create or update an extension attribute
  attribute set DEVICE NAME VALUE                set a text or pop-up attribute on a device
  attribute delete NAME
  inventory fields                               fields smart group criteria can use
  script list                                    the script library
  script show NAME
  script apply -f FILE.yaml                      create or update a script
  script delete NAME
  policy list
  policy show NAME                               what it does and its last runs
  policy apply -f FILE.yaml                      create or update a policy
  policy runs [NAME] [--device ID] [--output]    run history with output
  policy flush NAME [--device ID]                clear run history so it runs again
  policy delete NAME
  audit list
` + lifecycleUsage + `
tenants: a dedicated server per customer (uses MDM_CONTROL_URL, MDM_CONTROL_TOKEN; see docs/operations/multi-tenancy.md):
  tenants list
  tenants create SLUG [--name NAME] [--region fra1] [--size s-1vcpu-2gb] [--ref main] [--wait]
  tenants show SLUG
  tenants credentials SLUG                      admin token, CA and address; --env prints MDM_* lines for mdmctl
  tenants enrollment SLUG [--ttl-hours 24]      a new enrollment string for the tenant's devices
  tenants upgrade SLUG|--all [--ref REF] [--wait]
  tenants rotate-key SLUG [--valid-days 90]     new signing key; devices keep working
  tenants suspend SLUG                          power the server off (data kept)
  tenants resume SLUG
  tenants delete SLUG --confirm SLUG [--wait]   final snapshot, then delete the server and its address
`

func die(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "mdmctl: "+format+"\n", a...)
	os.Exit(1)
}

func main() {
	if len(os.Args) < 3 {
		fmt.Fprint(os.Stderr, usageText)
		os.Exit(2)
	}
	cmd, sub, args := os.Args[1], os.Args[2], os.Args[3:]
	if lifecycleCommand(cmd, sub, args) {
		return
	}
	switch cmd + " " + sub {
	case "keys init":
		keysInit(args)
	case "keys rotate":
		keysRotate(args)
	case "keys pq-init":
		keysPQInit(args)
	case "token create":
		tokenCreate(args)
	case "devices list":
		devicesList()
	case "devices revoke":
		if len(args) != 1 {
			die("usage: mdmctl devices revoke DEVICE_ID")
		}
		devicesRevoke(args[0])
	case "devices action":
		devicesAction(args)
	case "devices commands":
		if len(args) != 1 {
			die("usage: mdmctl devices commands DEVICE_ID")
		}
		devicesCommands(args[0])
	case "devices show":
		if len(args) != 1 {
			die("usage: mdmctl devices show DEVICE_ID")
		}
		devicesShow(args[0])
	case "agents versions":
		agentsVersions()
	case "agents update":
		agentsUpdate(args)
	case "agents auto-update":
		agentsAutoUpdate(args)
	case "profile apply":
		profileApply(args)
	case "profile export":
		profileExport(args)
	case "catalog list":
		catalogList()
	case "profile assign":
		profileAssign(args)
	case "profile unassign":
		if len(args) != 1 {
			die("usage: mdmctl profile unassign NAME")
		}
		call("PUT", "/v1/admin/profiles/"+args[0]+"/assignments", server.AssignRequest{Targets: []string{}}, nil)
		fmt.Printf("Profile %s is no longer assigned to any device.\n", args[0])
	case "profile list":
		profileList()
	case "profile delete":
		if len(args) != 1 {
			die("usage: mdmctl profile delete NAME")
		}
		call("DELETE", "/v1/admin/profiles/"+args[0], nil, nil)
		fmt.Printf("Deleted profile %s.\n", args[0])
	case "audit list":
		auditList()
	case "group list":
		groupList()
	case "group show":
		if len(args) != 1 {
			die("usage: mdmctl group show NAME")
		}
		groupShow(args[0])
	case "group apply":
		groupApply(args)
	case "group delete":
		if len(args) != 1 {
			die("usage: mdmctl group delete NAME")
		}
		call("DELETE", "/v1/admin/groups/"+args[0], nil, nil)
		fmt.Printf("Deleted group %s.\n", args[0])
	case "attribute list":
		attributeList()
	case "attribute apply":
		attributeApply(args)
	case "attribute set":
		if len(args) != 3 {
			die("usage: mdmctl attribute set DEVICE NAME VALUE")
		}
		call("PUT", "/v1/admin/devices/"+args[0]+"/attributes/"+args[1], server.AttributeValueRequest{Value: args[2]}, nil)
		fmt.Printf("Set %s on %s.\n", args[1], args[0])
	case "attribute delete":
		if len(args) != 1 {
			die("usage: mdmctl attribute delete NAME")
		}
		call("DELETE", "/v1/admin/attributes/"+args[0], nil, nil)
		fmt.Printf("Deleted attribute %s.\n", args[0])
	case "inventory fields":
		inventoryFields()
	case "script list":
		scriptList()
	case "script show":
		if len(args) != 1 {
			die("usage: mdmctl script show NAME")
		}
		scriptShow(args[0])
	case "script apply":
		scriptApply(args)
	case "script delete":
		if len(args) != 1 {
			die("usage: mdmctl script delete NAME")
		}
		call("DELETE", "/v1/admin/scripts/"+args[0], nil, nil)
		fmt.Printf("Deleted script %s.\n", args[0])
	case "policy list":
		policyList()
	case "policy show":
		if len(args) != 1 {
			die("usage: mdmctl policy show NAME")
		}
		policyShow(args[0])
	case "policy apply":
		policyApply(args)
	case "policy runs":
		policyRuns(args)
	case "policy flush":
		policyFlush(args)
	case "policy delete":
		if len(args) != 1 {
			die("usage: mdmctl policy delete NAME")
		}
		call("DELETE", "/v1/admin/policies/"+args[0], nil, nil)
		fmt.Printf("Deleted policy %s.\n", args[0])
	default:
		if cmd == "tenants" {
			tenantsCmd(sub, args)
			return
		}
		fmt.Fprint(os.Stderr, usageText)
		os.Exit(2)
	}
}

func keysInit(args []string) {
	fs := flag.NewFlagSet("keys init", flag.ExitOnError)
	out := fs.String("out", "", "output directory")
	tenant := fs.String("tenant", store.DefaultTenant, "tenant ID")
	days := fs.Int("valid-days", 90, "signing key validity in days")
	classical := fs.Bool("classical-only", false, "skip the ML-DSA-87 root (not recommended)")
	fs.Parse(args)
	if *out == "" {
		die("--out is required")
	}
	rootPath := filepath.Join(*out, "root", keys.RootKeyFile)
	if _, err := os.Stat(rootPath); err == nil {
		die("%s already exists; use `mdmctl keys rotate` to issue a new signing key", rootPath)
	}
	root, err := signing.GenerateKey()
	if err != nil {
		die("%v", err)
	}
	if err := signing.WriteKey(rootPath, "root", root); err != nil {
		die("%v", err)
	}
	var pqRoot *mldsa.PrivateKey
	if !*classical {
		if pqRoot, err = signing.GeneratePQKey(); err != nil {
			die("%v", err)
		}
		if err := signing.WritePQKey(filepath.Join(*out, "root", keys.PQRootKeyFile), "root", pqRoot); err != nil {
			die("%v", err)
		}
	}
	cert, err := keys.IssueSigningKey(root, pqRoot, *tenant, filepath.Join(*out, "server"), time.Duration(*days)*24*time.Hour)
	if err != nil {
		die("%v", err)
	}
	fmt.Printf("Root keys:   %s  (key id %s", filepath.Join(*out, "root"), cert.RootKeyID)
	if cert.PQ != nil {
		fmt.Printf(", ML-DSA-87 %s", cert.PQ.RootKeyID)
	}
	fmt.Println("). Keep them offline; the server must not have them.")
	fmt.Printf("Server keys: %s  (signing key %s, valid until %s)\n", filepath.Join(*out, "server"), cert.KeyID, cert.NotAfter.Format(time.DateOnly))
}

func keysRotate(args []string) {
	fs := flag.NewFlagSet("keys rotate", flag.ExitOnError)
	rootPath := fs.String("root", "", "path to root.key (root-pq.key next to it is used too)")
	serverDir := fs.String("server-dir", "", "server key directory to update")
	tenant := fs.String("tenant", store.DefaultTenant, "tenant ID")
	days := fs.Int("valid-days", 90, "signing key validity in days")
	fs.Parse(args)
	tenantFromServerDir(fs, tenant, *serverDir)
	if *rootPath == "" || *serverDir == "" {
		die("--root and --server-dir are required")
	}
	root, err := signing.ReadKey(*rootPath)
	if err != nil {
		die("%v", err)
	}
	pqRoot, err := keys.ReadPQRootBeside(*rootPath)
	if err != nil {
		die("%v", err)
	}
	cert, err := keys.IssueSigningKey(root, pqRoot, *tenant, *serverDir, time.Duration(*days)*24*time.Hour)
	if err != nil {
		die("%v", err)
	}
	kind := "ed25519"
	if cert.PQ != nil {
		kind = "ed25519 + ML-DSA-87"
	}
	fmt.Printf("New signing key %s (%s), valid until %s. Restart the server to use it.\n", cert.KeyID, kind, cert.NotAfter.Format(time.DateOnly))
}

// tenantFromServerDir takes the tenant from the server key directory's
// root.pub.json when --tenant wasn't given, so a rotation can't silently
// switch a server to another tenant ID.
func tenantFromServerDir(fs *flag.FlagSet, tenant *string, serverDir string) {
	set := false
	fs.Visit(func(f *flag.Flag) { set = set || f.Name == "tenant" })
	var rp keys.RootPublic
	if serverDir == "" || signing.ReadJSON(filepath.Join(serverDir, keys.RootPublicFile), &rp) != nil || rp.TenantID == "" {
		return
	}
	if !set {
		*tenant = rp.TenantID
	} else if *tenant != rp.TenantID {
		die("--tenant %s, but %s is for tenant %s", *tenant, filepath.Join(serverDir, keys.RootPublicFile), rp.TenantID)
	}
}

// keysPQInit adds an ML-DSA-87 root to a tenant that has only an ed25519
// root, and issues a hybrid signing key. Enrolled devices pin the new root
// from the ed25519 root's endorsement on their next bundle.
func keysPQInit(args []string) {
	fs := flag.NewFlagSet("keys pq-init", flag.ExitOnError)
	rootPath := fs.String("root", "", "path to root.key; root-pq.key is created next to it")
	serverDir := fs.String("server-dir", "", "server key directory to update")
	tenant := fs.String("tenant", store.DefaultTenant, "tenant ID")
	days := fs.Int("valid-days", 90, "signing key validity in days")
	fs.Parse(args)
	tenantFromServerDir(fs, tenant, *serverDir)
	if *rootPath == "" || *serverDir == "" {
		die("--root and --server-dir are required")
	}
	pqPath := filepath.Join(filepath.Dir(*rootPath), keys.PQRootKeyFile)
	if _, err := os.Stat(pqPath); err == nil {
		die("%s already exists; use `mdmctl keys rotate` to issue a new signing key", pqPath)
	}
	root, err := signing.ReadKey(*rootPath)
	if err != nil {
		die("%v", err)
	}
	pqRoot, err := signing.GeneratePQKey()
	if err != nil {
		die("%v", err)
	}
	if err := signing.WritePQKey(pqPath, "root", pqRoot); err != nil {
		die("%v", err)
	}
	cert, err := keys.IssueSigningKey(root, pqRoot, *tenant, *serverDir, time.Duration(*days)*24*time.Hour)
	if err != nil {
		die("%v", err)
	}
	fmt.Printf("ML-DSA-87 root %s written to %s. Keep it offline with root.key.\n", cert.PQ.RootKeyID, pqPath)
	fmt.Printf("New hybrid signing key %s, valid until %s. Restart the server to use it; devices pin the new root on their next update.\n", cert.KeyID, cert.NotAfter.Format(time.DateOnly))
}

// --- API client ---

func client() (*http.Client, string, string) {
	srv := strings.TrimRight(os.Getenv("MDM_SERVER"), "/")
	tok := os.Getenv("MDM_ADMIN_TOKEN")
	caFile := os.Getenv("MDM_CA_FILE")
	if srv == "" || tok == "" || caFile == "" {
		die("set MDM_SERVER (e.g. https://localhost:8443), MDM_ADMIN_TOKEN and MDM_CA_FILE (the server's ca.crt)")
	}
	b, err := os.ReadFile(caFile)
	if err != nil {
		die("%v", err)
	}
	ca, err := pki.ParseCertPEM(b)
	if err != nil {
		die("%s: %v", caFile, err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: pki.AdminTLS(pool)}}, srv, tok
}

func call(method, path string, body, out any) {
	c, srv, tok := client()
	var r io.Reader
	ctype := "application/json"
	if raw, ok := body.([]byte); ok {
		r, ctype = bytes.NewReader(raw), "application/yaml"
	} else if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, srv+path, r)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", ctype)
	resp, err := c.Do(req)
	if err != nil {
		die("%v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(resp.Body)
		die("%s %s: %s %s", method, path, resp.Status, strings.TrimSpace(string(b)))
	}
	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			die("decode response: %v", err)
		}
	}
}

func tokenCreate(args []string) {
	fs := flag.NewFlagSet("token create", flag.ExitOnError)
	label := fs.String("label", "", "label for the audit log")
	ttl := fs.Int("ttl-hours", 24, "hours until the token expires")
	fs.Parse(args)
	var resp server.CreateTokenResponse
	call("POST", "/v1/admin/enrollment-tokens", server.CreateTokenRequest{Label: *label, TTLHours: *ttl}, &resp)
	fmt.Fprintf(os.Stderr, "Single-use enrollment string, expires %s. On the device run:\n  sudo mdm-agent enroll '<string>'\n", resp.ExpiresAt.Local().Format(time.RFC1123))
	fmt.Println(resp.Enrollment)
}

func devicesList() {
	var devs []server.DeviceView
	call("GET", "/v1/admin/devices", nil, &devs)
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "DEVICE\tHOSTNAME\tOS\tARCH\tAGENT\tSTATE\tUSER\tLAST SEEN")
	for _, d := range devs {
		state := d.State
		if d.Managed() {
			if d.Online {
				state += ", online"
			} else {
				state += ", offline"
			}
		}
		if d.ReviewReason != "" {
			state += ", needs review"
		}
		user := ""
		if d.User != nil {
			user = d.User.UserName
		}
		seen := "never"
		if d.LastSeenAt != nil {
			seen = time.Since(*d.LastSeenAt).Round(time.Second).String() + " ago"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", d.ID, d.Hostname, d.OSPretty, d.Arch, d.AgentVersion, state, user, seen)
	}
	w.Flush()
}

func devicesRevoke(id string) {
	call("POST", "/v1/admin/devices/"+id+"/revoke", nil, nil)
	fmt.Printf("Revoked %s.\n", id)
}

func devicesAction(args []string) {
	wait := false
	var pos []string
	for _, a := range args {
		if a == "--wait" {
			wait = true
		} else {
			pos = append(pos, a)
		}
	}
	if len(pos) != 2 {
		die("usage: mdmctl devices action DEVICE_ID lock|reenroll|retire|update_agent [--wait]")
	}
	id, action := pos[0], pos[1]
	var c store.Command
	call("POST", "/v1/admin/devices/"+id+"/actions", server.ActionRequest{Action: action}, &c)
	fmt.Printf("Queued %s for %s as %s (%s).\n", action, id, c.ID, c.State)
	if !wait {
		return
	}
	deadline := time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) {
		var cs []store.Command
		call("GET", "/v1/admin/devices/"+id+"/commands", nil, &cs)
		for _, x := range cs {
			if x.ID == c.ID && !x.Open() {
				fmt.Printf("%s: %s %s\n", x.ID, x.State, x.Detail)
				if x.State != store.CmdSucceeded {
					os.Exit(1)
				}
				return
			}
		}
		time.Sleep(time.Second)
	}
	die("%s is still waiting for the device (it is delivered when the device connects)", c.ID)
}

func devicesCommands(id string) {
	var cs []store.Command
	call("GET", "/v1/admin/devices/"+id+"/commands", nil, &cs)
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "COMMAND\tACTION\tSTATE\tCREATED\tDETAIL")
	for _, c := range cs {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", c.ID, c.Action, c.State, c.CreatedAt.Local().Format("2006-01-02 15:04:05"), c.Detail)
	}
	w.Flush()
}

func auditList() {
	var entries []store.AuditEntry
	call("GET", "/v1/admin/audit", nil, &entries)
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "TIME\tACTOR\tACTION\tTARGET\tDETAIL")
	for _, e := range entries {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", e.At.Local().Format(time.DateTime), e.Actor, e.Action, e.Target, string(e.Detail))
	}
	w.Flush()
}
