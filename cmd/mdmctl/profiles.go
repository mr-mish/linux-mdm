package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/mr-mish/linux-mdm/internal/server"
	"github.com/mr-mish/linux-mdm/internal/store"
)

// profileFile is the YAML format admins write.
type profileFile struct {
	Name         string `yaml:"name"`
	Enforcement  string `yaml:"enforcement"`
	Declarations []struct {
		Identifier string         `yaml:"identifier"`
		Domain     string         `yaml:"domain"`
		Settings   map[string]any `yaml:"settings"`
	} `yaml:"declarations"`
}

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
	var pf profileFile
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&pf); err != nil {
		die("%s: %v", *file, err)
	}
	if pf.Name == "" {
		die("%s: name is required", *file)
	}
	req := server.ProfileRequest{Enforcement: pf.Enforcement}
	for _, d := range pf.Declarations {
		settings, err := json.Marshal(d.Settings)
		if err != nil {
			die("%s: %v", d.Identifier, err)
		}
		if d.Settings == nil {
			settings = []byte(`{}`)
		}
		req.Declarations = append(req.Declarations, server.ConfigDeclaration{Identifier: d.Identifier, Domain: d.Domain, Settings: settings})
	}
	var p store.Profile
	call("PUT", "/v1/admin/profiles/"+pf.Name, req, &p)
	fmt.Printf("Profile %s (%s):\n", p.Name, p.Enforcement)
	for _, d := range p.Declarations {
		fmt.Printf("  %-45s v%d\n", d.Identifier, d.Version)
	}
	if len(p.Targets) == 0 {
		fmt.Printf("Not assigned yet. Run: mdmctl profile assign %s --all\n", p.Name)
	} else {
		fmt.Printf("Pushed to: %s\n", strings.Join(p.Targets, ", "))
	}
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func profileAssign(args []string) {
	if len(args) < 1 || strings.HasPrefix(args[0], "-") {
		die("usage: mdmctl profile assign NAME (--all | --device ID ...)")
	}
	name := args[0]
	fs := flag.NewFlagSet("profile assign", flag.ExitOnError)
	all := fs.Bool("all", false, "assign to every device")
	var devices multi
	fs.Var(&devices, "device", "device ID (repeatable)")
	fs.Parse(args[1:])
	targets := []string(devices)
	if *all {
		targets = append(targets, store.AssignAll)
	}
	if len(targets) == 0 {
		die("give --all or at least one --device")
	}
	var p store.Profile
	call("PUT", "/v1/admin/profiles/"+name+"/assignments", server.AssignRequest{Targets: targets}, &p)
	fmt.Printf("Profile %s assigned to: %s\n", p.Name, strings.Join(p.Targets, ", "))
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
