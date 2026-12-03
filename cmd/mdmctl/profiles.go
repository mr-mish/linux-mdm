package main

import (
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/mr-mish/linux-mdm/internal/catalog"
	"github.com/mr-mish/linux-mdm/internal/server"
	"github.com/mr-mish/linux-mdm/internal/store"
)

func profileApply(args []string) {
	fs := flag.NewFlagSet("profile apply", flag.ExitOnError)
	file := fs.String("f", "", "profile YAML file")
	fs.Parse(args)
	if *file == "" {
		die("usage: mdmctl profile apply -f FILE.yaml")
	}
	b, err := os.ReadFile(*file)
	if err != nil {
		die("%v", err)
	}
	// The server checks the file against its catalog and resolves
	// assign_to, so errors match what the console shows.
	var pf server.ProfileFile
	call("POST", "/v1/admin/profiles/yaml/parse", b, &pf)
	var p store.Profile
	call("PUT", "/v1/admin/profiles/"+pf.Name, server.ProfileRequest{Enforcement: pf.Enforcement, Declarations: pf.Declarations, SelfService: pf.SelfService}, &p)
	if len(pf.AssignTo) > 0 {
		call("PUT", "/v1/admin/profiles/"+pf.Name+"/assignments", server.AssignRequest{Targets: pf.Targets, Exclusions: pf.Exclusions}, &p)
	}
	fmt.Printf("Profile %s (%s):\n", p.Name, p.Enforcement)
	for _, d := range p.Declarations {
		fmt.Printf("  %-50s v%d\n", d.Identifier, d.Version)
	}
	if len(p.Targets) == 0 {
		fmt.Printf("Not assigned yet. Run: mdmctl profile assign %s --all\n", p.Name)
	} else {
		fmt.Printf("Pushed to: %s\n", strings.Join(p.Targets, ", "))
	}
}

func profileExport(args []string) {
	if len(args) != 1 {
		die("usage: mdmctl profile export NAME > NAME.yaml")
	}
	c, srv, tok := client()
	req, _ := http.NewRequest("GET", srv+"/v1/admin/profiles/"+args[0]+"/yaml", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := c.Do(req)
	if err != nil {
		die("%v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		die("%s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	os.Stdout.Write(b)
}

func catalogList() {
	var cat struct {
		Domains []catalog.Domain `json:"domains"`
	}
	call("GET", "/v1/admin/catalog", nil, &cat)
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "DOMAIN\tCATEGORY\tTITLE\tSETTINGS")
	for _, d := range cat.Domains {
		keys := make([]string, len(d.Fields))
		for i, f := range d.Fields {
			keys[i] = f.Key
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", d.Domain, d.Category, d.Title, strings.Join(keys, ", "))
	}
	tw.Flush()
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func profileAssign(args []string) {
	if len(args) < 1 || strings.HasPrefix(args[0], "-") {
		die("usage: mdmctl profile assign NAME [--all] [--group NAME] [--device ID] [--exclude-group NAME] [--exclude-device ID]")
	}
	name := args[0]
	fs := flag.NewFlagSet("profile assign", flag.ExitOnError)
	all := fs.Bool("all", false, "assign to every device")
	var devices, groups, xdevices, xgroups multi
	fs.Var(&devices, "device", "device ID (repeatable)")
	fs.Var(&groups, "group", "device group (repeatable)")
	fs.Var(&xdevices, "exclude-device", "device ID to leave out (repeatable)")
	fs.Var(&xgroups, "exclude-group", "device group to leave out (repeatable)")
	fs.Parse(args[1:])
	targets := []string(devices)
	if *all {
		targets = append(targets, store.AssignAll)
	}
	for _, g := range groups {
		targets = append(targets, store.GroupTarget(g))
	}
	if len(targets) == 0 {
		die("give --all, --group or --device")
	}
	exclusions := []string(xdevices)
	for _, g := range xgroups {
		exclusions = append(exclusions, store.GroupTarget(g))
	}
	var p store.Profile
	call("PUT", "/v1/admin/profiles/"+name+"/assignments", server.AssignRequest{Targets: targets, Exclusions: exclusions}, &p)
	fmt.Printf("Profile %s assigned to: %s\n", p.Name, strings.Join(p.Targets, ", "))
	if len(p.Exclusions) > 0 {
		fmt.Printf("Except: %s\n", strings.Join(p.Exclusions, ", "))
	}
}

func profileList() {
	var ps []store.Profile
	call("GET", "/v1/admin/profiles", nil, &ps)
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "PROFILE\tENFORCEMENT\tDECLARATIONS\tASSIGNED TO\tUPDATED")
	for _, p := range ps {
		targets := strings.Join(p.Targets, ", ")
		if targets == "" {
			targets = "-"
		}
		if len(p.Exclusions) > 0 {
			targets += " except " + strings.Join(p.Exclusions, ", ")
		}
		fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%s\n", p.Name, p.Enforcement, len(p.Declarations), targets, p.UpdatedAt.Local().Format(time.DateTime))
	}
	w.Flush()
}

func devicesShow(id string) {
	var v server.DeviceStatusView
	call("GET", "/v1/admin/devices/"+id+"/status", nil, &v)
	d := v.Device
	state := "offline"
	if d.Online {
		state = "online"
	}
	if d.RevokedAt != nil {
		state = "revoked"
	}
	fmt.Printf("%s  %s  %s  %s  agent %s  (%s)\n\n", d.ID, d.Hostname, d.OSPretty, d.Arch, d.AgentVersion, state)
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "DOMAIN\tPROFILE\tVERSION\tSTATE\tDETAIL")
	for _, dv := range v.Declarations {
		fmt.Fprintf(w, "%s\t%s\tv%d\t%s\t%s\n", dv.Domain, dv.Profile, dv.Version, dv.State, dv.Reason)
	}
	w.Flush()
	if len(v.Items) > 0 {
		fmt.Println()
		w = tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "INVENTORY\tVALUE")
		for _, it := range v.Items {
			fmt.Fprintf(w, "%s\t%s\n", it.Key, string(it.Value))
		}
		w.Flush()
	}
}
