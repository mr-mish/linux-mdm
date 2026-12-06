package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/mr-mish/linux-mdm/internal/control"
)

// controlCall calls the mdm-control API.
func controlCall(method, path string, body, out any) {
	base := strings.TrimRight(os.Getenv("MDM_CONTROL_URL"), "/")
	tok := os.Getenv("MDM_CONTROL_TOKEN")
	if base == "" || tok == "" {
		die("set MDM_CONTROL_URL (e.g. http://127.0.0.1:8090) and MDM_CONTROL_TOKEN")
	}
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, base+path, r)
	if err != nil {
		die("%v", err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 5 * time.Minute}).Do(req)
	if err != nil {
		die("%v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(b, &e) == nil && e.Error != "" {
			die("%s", e.Error)
		}
		die("%s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			die("decode: %v", err)
		}
	}
}

// slugAndFlags splits "SLUG --flag ..." so flags may follow the slug.
func slugAndFlags(fs *flag.FlagSet, args []string, usage string) string {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		die("usage: mdmctl %s", usage)
	}
	fs.Parse(args[1:])
	return args[0]
}

func tenantsCmd(sub string, args []string) {
	switch sub {
	case "list":
		tenantsList()
	case "create":
		tenantsCreate(args)
	case "show":
		fs := flag.NewFlagSet("tenants show", flag.ExitOnError)
		tenantShow(slugAndFlags(fs, args, "tenants show SLUG"))
	case "credentials":
		tenantsCredentials(args)
	case "enrollment":
		fs := flag.NewFlagSet("tenants enrollment", flag.ExitOnError)
		ttl := fs.Int("ttl-hours", 24, "hours until it expires")
		slug := slugAndFlags(fs, args, "tenants enrollment SLUG [--ttl-hours 24]")
		var out struct {
			Enrollment string `json:"enrollment"`
		}
		controlCall("POST", "/v1/tenants/"+url.PathEscape(slug)+"/enrollment", map[string]int{"ttl_hours": *ttl}, &out)
		fmt.Fprintf(os.Stderr, "Single-use enrollment string for %s. On the device run:\n  sudo mdm-agent enroll '<string>'\n", slug)
		fmt.Println(out.Enrollment)
	case "upgrade":
		tenantsUpgrade(args)
	case "rotate-key":
		fs := flag.NewFlagSet("tenants rotate-key", flag.ExitOnError)
		days := fs.Int("valid-days", 90, "signing key validity in days")
		slug := slugAndFlags(fs, args, "tenants rotate-key SLUG [--valid-days 90]")
		var t control.TenantView
		controlCall("POST", "/v1/tenants/"+url.PathEscape(slug)+"/rotate-key", map[string]int{"valid_days": *days}, &t)
		fmt.Printf("New signing key for %s, valid until %s. Devices keep working.\n", slug, t.SigningKeyExpires.Local().Format(time.RFC1123))
	case "suspend", "resume":
		fs := flag.NewFlagSet("tenants "+sub, flag.ExitOnError)
		slug := slugAndFlags(fs, args, "tenants "+sub+" SLUG")
		var t control.TenantView
		controlCall("POST", "/v1/tenants/"+url.PathEscape(slug)+"/"+sub, nil, &t)
		fmt.Printf("%s is %s\n", slug, t.Status)
	case "delete":
		fs := flag.NewFlagSet("tenants delete", flag.ExitOnError)
		confirm := fs.String("confirm", "", "repeat the slug to confirm")
		wait := fs.Bool("wait", false, "wait until it is deleted")
		slug := slugAndFlags(fs, args, "tenants delete SLUG --confirm SLUG")
		if *confirm != slug {
			die("deleting %s removes its server and address (after a final snapshot). Repeat the slug: --confirm %s", slug, slug)
		}
		controlCall("DELETE", "/v1/tenants/"+url.PathEscape(slug)+"?confirm="+url.QueryEscape(*confirm), nil, nil)
		fmt.Fprintf(os.Stderr, "Deleting %s: final snapshot, then the server and its address.\n", slug)
		if *wait {
			waitTenant(slug)
		}
	default:
		fmt.Fprint(os.Stderr, usageText)
		os.Exit(2)
	}
}

func tenantsList() {
	var ts []control.TenantView
	controlCall("GET", "/v1/tenants", nil, &ts)
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "TENANT\tNAME\tSTATUS\tADDRESS\tVERSION\tREGION\tSIZE")
	for _, t := range ts {
		st := t.Status
		if t.Step != "" && control.Busy(t.Status) {
			st += ": " + t.Step
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", t.Slug, t.Name, st, t.URL, strings.TrimSpace(t.Version+" ("+t.Ref+")"), t.Region, t.Size)
	}
	w.Flush()
}

func tenantShow(slug string) control.TenantView {
	var t control.TenantView
	controlCall("GET", "/v1/tenants/"+url.PathEscape(slug), nil, &t)
	fmt.Printf("Tenant:      %s (%s)\n", t.Slug, t.Name)
	fmt.Printf("Status:      %s\n", t.Status)
	if t.Step != "" {
		fmt.Printf("Step:        %s\n", t.Step)
	}
	if t.Error != "" {
		fmt.Printf("Error:       %s\n", t.Error)
	}
	fmt.Printf("Server:      %s %s %s\n", t.Provider, t.Region, t.Size)
	if t.URL != "" {
		fmt.Printf("Address:     %s\n", t.URL)
	}
	fmt.Printf("Version:     %s (ref %s)\n", t.Version, t.Ref)
	if t.CAFingerprint != "" {
		fmt.Printf("CA SHA-256:  %s\n", t.CAFingerprint)
	}
	if t.SigningKeyExpires != nil {
		fmt.Printf("Signing key: expires %s\n", t.SigningKeyExpires.Local().Format(time.RFC1123))
	}
	for k, v := range t.Resources {
		fmt.Printf("Resource:    %s %s\n", k, v)
	}
	if t.SnapshotID != "" {
		fmt.Printf("Snapshot:    %s\n", t.SnapshotID)
	}
	return t
}

func tenantsCreate(args []string) {
	fs := flag.NewFlagSet("tenants create", flag.ExitOnError)
	name := fs.String("name", "", "customer name")
	region := fs.String("region", "", "region (default fra1)")
	size := fs.String("size", "", "server size (default s-1vcpu-2gb)")
	ref := fs.String("ref", "", "version: git tag, branch or commit (default: mdm-control's --ref)")
	wait := fs.Bool("wait", false, "wait until the server is ready and print its credentials")
	slug := slugAndFlags(fs, args, "tenants create SLUG [--name NAME] [--region fra1] [--size s-1vcpu-2gb] [--ref main] [--wait]")
	var t control.TenantView
	controlCall("POST", "/v1/tenants", control.CreateRequest{Slug: slug, Name: *name, Region: *region, Size: *size, Ref: *ref}, &t)
	fmt.Fprintf(os.Stderr, "Creating %s (%s %s %s). The first boot builds the server; allow 10-20 minutes.\n", slug, t.Provider, t.Region, t.Size)
	if !*wait {
		fmt.Fprintf(os.Stderr, "Follow it with: mdmctl tenants show %s\n", slug)
		return
	}
	if waitTenant(slug).Status == control.StatusReady {
		tenantsCredentials([]string{slug})
	}
}

// waitTenant polls until no operation runs on the tenant.
func waitTenant(slug string) control.TenantView {
	last := ""
	for {
		var t control.TenantView
		controlCall("GET", "/v1/tenants/"+url.PathEscape(slug), nil, &t)
		if s := t.Status + ": " + t.Step; s != last && t.Step != "" {
			fmt.Fprintf(os.Stderr, "  %s\n", t.Step)
			last = s
		}
		if !control.Busy(t.Status) {
			if t.Status == control.StatusFailed {
				die("%s failed: %s", slug, t.Error)
			}
			fmt.Fprintf(os.Stderr, "%s is %s\n", slug, t.Status)
			return t
		}
		time.Sleep(10 * time.Second)
	}
}

func tenantsCredentials(args []string) {
	fs := flag.NewFlagSet("tenants credentials", flag.ExitOnError)
	asEnv := fs.Bool("env", false, "print export lines for mdmctl (writes the CA to SLUG-ca.crt)")
	slug := slugAndFlags(fs, args, "tenants credentials SLUG [--env]")
	var c control.Credentials
	controlCall("GET", "/v1/tenants/"+url.PathEscape(slug)+"/credentials", nil, &c)
	if *asEnv {
		caFile := slug + "-ca.crt"
		if err := os.WriteFile(caFile, []byte(c.CAPEM), 0o644); err != nil {
			die("%v", err)
		}
		fmt.Printf("export MDM_SERVER=%s\nexport MDM_ADMIN_TOKEN=%s\nexport MDM_CA_FILE=%s\n", c.URL, c.AdminToken, caFile)
		return
	}
	fmt.Printf("Console and API: %s\n", c.URL)
	fmt.Printf("Admin token:     %s\n", c.AdminToken)
	fmt.Printf("CA SHA-256:      %s\n", c.CAFingerprint)
	if c.Enrollment != "" {
		fmt.Printf("Last enrollment string (single use; make more with `mdmctl tenants enrollment %s`):\n%s\n", slug, c.Enrollment)
	}
	fmt.Fprintf(os.Stderr, "\nFor mdmctl against this tenant: eval \"$(mdmctl tenants credentials %s --env)\"\n", slug)
}

func tenantsUpgrade(args []string) {
	fs := flag.NewFlagSet("tenants upgrade", flag.ExitOnError)
	ref := fs.String("ref", "", "version: git tag, branch or commit (default: the tenant's current ref, i.e. its newest commit)")
	wait := fs.Bool("wait", false, "wait until the upgrade finishes")
	if len(args) > 0 && args[0] == "--all" {
		fs.Parse(args[1:])
		if *ref == "" {
			die("give the version to upgrade every tenant to: --all --ref v0.10.0")
		}
		var out struct {
			Tenants []string `json:"tenants"`
		}
		controlCall("POST", "/v1/tenants/upgrade", map[string]string{"ref": *ref}, &out)
		fmt.Printf("Upgrading %s to %s, one at a time; it stops at the first failure. Follow it with: mdmctl tenants list\n", strings.Join(out.Tenants, ", "), *ref)
		return
	}
	slug := slugAndFlags(fs, args, "tenants upgrade SLUG|--all [--ref REF] [--wait]")
	controlCall("POST", "/v1/tenants/"+url.PathEscape(slug)+"/upgrade", map[string]string{"ref": *ref}, nil)
	fmt.Fprintf(os.Stderr, "Upgrading %s. The server backs up first and rolls back if the new version doesn't start.\n", slug)
	if *wait {
		t := waitTenant(slug)
		fmt.Printf("%s runs %s (%s)\n", slug, t.Version, t.Ref)
	}
}
