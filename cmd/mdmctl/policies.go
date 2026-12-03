package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/mr-mish/linux-mdm/internal/protocol"
	"github.com/mr-mish/linux-mdm/internal/server"
	"github.com/mr-mish/linux-mdm/internal/store"
)

// scriptFile is a library script as written in YAML. The body is either
// inline (script) or in a file next to the YAML (file).
type scriptFile struct {
	Name           string   `yaml:"name"`
	Category       string   `yaml:"category"`
	Notes          string   `yaml:"notes"`
	Parameters     []string `yaml:"parameters"`
	TimeoutSeconds int      `yaml:"timeout_seconds"`
	OS             []string `yaml:"os"`
	Script         string   `yaml:"script"`
	File           string   `yaml:"file"`
}

// policyFile is a policy as written in YAML.
type policyFile struct {
	Name        string   `yaml:"name"`
	Enabled     *bool    `yaml:"enabled"`
	Category    string   `yaml:"category"`
	Triggers    []string `yaml:"triggers"`
	CustomEvent string   `yaml:"custom_event"`
	Frequency   string   `yaml:"frequency"`
	Scope       struct {
		Targets    []string `yaml:"targets"`
		Exclusions []string `yaml:"exclusions"`
	} `yaml:"scope"`
	Packages []struct {
		Action   string              `yaml:"action"`
		Names    []string            `yaml:"names"`
		ByFamily map[string][]string `yaml:"by_family"`
	} `yaml:"packages"`
	Scripts []struct {
		Name     string `yaml:"name"`
		Priority string `yaml:"priority"`
		// Parameters map $4 to $11 to values: {4: dark, 5: "false"}.
		Parameters map[int]string `yaml:"parameters"`
	} `yaml:"scripts"`
	Files *struct {
		Command string   `yaml:"command"`
		Delete  []string `yaml:"delete"`
		Kill    []string `yaml:"kill"`
	} `yaml:"files"`
	Maintenance *struct {
		UpdateInventory bool `yaml:"update_inventory"`
	} `yaml:"maintenance"`
	Retry           *protocol.PolicyRetry           `yaml:"retry"`
	UserInteraction *protocol.PolicyUserInteraction `yaml:"user_interaction"`
	SelfService     *protocol.SelfService           `yaml:"self_service"`
	Limits          *struct {
		Days        []string  `yaml:"days"`
		Start       string    `yaml:"start"`
		End         string    `yaml:"end"`
		WiredOnly   bool      `yaml:"wired_only"`
		Networks    []string  `yaml:"networks"`
		ActiveFrom  time.Time `yaml:"active_from"`
		ActiveUntil time.Time `yaml:"active_until"`
	} `yaml:"limits"`
}

// yamlPath returns the -f argument, for resolving files next to it.
func yamlPath(args []string) string {
	for i, a := range args {
		if (a == "-f" || a == "--f") && i+1 < len(args) {
			return args[i+1]
		}
		if v, ok := strings.CutPrefix(a, "-f="); ok {
			return v
		}
	}
	return ""
}

func scriptApply(args []string) {
	var f scriptFile
	readYAML(args, "script apply", &f)
	if f.Name == "" {
		die("name is required")
	}
	body := f.Script
	if f.File != "" {
		if body != "" {
			die("use script or file, not both")
		}
		p := f.File
		if !filepath.IsAbs(p) {
			p = filepath.Join(filepath.Dir(yamlPath(args)), p)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			die("%v", err)
		}
		body = string(b)
	}
	var sc store.Script
	call("PUT", "/v1/admin/scripts/"+f.Name, server.ScriptRequest{
		Category: f.Category, Notes: f.Notes, Body: body, Parameters: f.Parameters, TimeoutSeconds: f.TimeoutSeconds, OSIDs: f.OS,
	}, &sc)
	fmt.Printf("Script %s saved (%d lines).\n", sc.Name, strings.Count(strings.TrimRight(sc.Body, "\n"), "\n")+1)
}

func scriptList() {
	var ss []store.Script
	call("GET", "/v1/admin/scripts", nil, &ss)
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "SCRIPT\tCATEGORY\tPARAMETERS\tOS\tUPDATED")
	for _, s := range ss {
		osIDs := strings.Join(s.OSIDs, ",")
		if osIDs == "" {
			osIDs = "any"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", s.Name, dash(s.Category), dash(strings.Join(s.Parameters, ", ")), osIDs, s.UpdatedAt.Local().Format("2006-01-02 15:04"))
	}
	w.Flush()
}

func scriptShow(name string) {
	var s store.Script
	call("GET", "/v1/admin/scripts/"+name, nil, &s)
	fmt.Printf("Script %s", s.Name)
	if s.Category != "" {
		fmt.Printf(" (%s)", s.Category)
	}
	fmt.Println()
	if s.Notes != "" {
		fmt.Println(s.Notes)
	}
	for i, p := range s.Parameters {
		fmt.Printf("  $%d  %s\n", i+4, p)
	}
	fmt.Println("---")
	fmt.Print(s.Body)
	if !strings.HasSuffix(s.Body, "\n") {
		fmt.Println()
	}
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func policyApply(args []string) {
	var f policyFile
	readYAML(args, "policy apply", &f)
	if f.Name == "" {
		die("name is required")
	}
	req := server.PolicyRequest{
		Enabled: f.Enabled, Category: f.Category, Triggers: f.Triggers, CustomEvent: f.CustomEvent, Frequency: f.Frequency,
		Targets: f.Scope.Targets, Exclusions: f.Scope.Exclusions, Retry: f.Retry,
		UserInteraction: f.UserInteraction, SelfService: f.SelfService,
	}
	if l := f.Limits; l != nil {
		req.Limits = &protocol.PolicyLimits{Days: l.Days, Start: l.Start, End: l.End, WiredOnly: l.WiredOnly, Networks: l.Networks, ActiveFrom: l.ActiveFrom, ActiveUntil: l.ActiveUntil}
	}
	for _, p := range f.Packages {
		req.Packages = append(req.Packages, protocol.PolicyPackages{Action: p.Action, Names: p.Names, ByFamily: p.ByFamily})
	}
	for _, s := range f.Scripts {
		ref := store.PolicyScriptRef{Name: s.Name, Priority: s.Priority}
		for n, v := range s.Parameters {
			if n < 4 || n > 11 {
				die("script %s: parameters are numbered 4 to 11, not %d", s.Name, n)
			}
			for len(ref.Parameters) < n-3 {
				ref.Parameters = append(ref.Parameters, "")
			}
			ref.Parameters[n-4] = v
		}
		req.Scripts = append(req.Scripts, ref)
	}
	if f.Files != nil {
		req.Files = &protocol.PolicyFiles{Command: f.Files.Command, DeleteFiles: f.Files.Delete, KillProcesses: f.Files.Kill}
	}
	if f.Maintenance != nil {
		req.Maintenance = &protocol.PolicyMaint{UpdateInventory: f.Maintenance.UpdateInventory}
	}
	var p server.PolicyView
	call("PUT", "/v1/admin/policies/"+f.Name, req, &p)
	state := "enabled"
	if !p.Enabled {
		state = "disabled"
	}
	fmt.Printf("Policy %s (%s, v%d): %s, %s, scoped to %d devices.\n", p.Name, state, p.Version, strings.Join(p.Triggers, " + "), p.Frequency, p.Devices)
}

func policyList() {
	var ps []server.PolicyView
	call("GET", "/v1/admin/policies", nil, &ps)
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "POLICY\tENABLED\tTRIGGERS\tFREQUENCY\tDEVICES\tSCOPE")
	for _, p := range ps {
		trig := strings.Join(p.Triggers, ",")
		if p.CustomEvent != "" {
			trig = strings.Replace(trig, "custom", "custom:"+p.CustomEvent, 1)
		}
		scope := strings.Join(p.Targets, ",")
		if len(p.Exclusions) > 0 {
			scope += " except " + strings.Join(p.Exclusions, ",")
		}
		fmt.Fprintf(w, "%s\t%v\t%s\t%s\t%d\t%s\n", p.Name, p.Enabled, trig, p.Frequency, p.Devices, dash(scope))
	}
	w.Flush()
}

func policyShow(name string) {
	var p server.PolicyView
	call("GET", "/v1/admin/policies/"+name, nil, &p)
	fmt.Printf("Policy %s v%d (enabled: %v)\n", p.Name, p.Version, p.Enabled)
	fmt.Printf("  triggers:   %s", strings.Join(p.Triggers, ", "))
	if p.CustomEvent != "" {
		fmt.Printf(" (event %s)", p.CustomEvent)
	}
	fmt.Printf("\n  frequency:  %s\n  scope:      %s", p.Frequency, dash(strings.Join(p.Targets, ", ")))
	if len(p.Exclusions) > 0 {
		fmt.Printf(" except %s", strings.Join(p.Exclusions, ", "))
	}
	fmt.Printf(" (%d devices)\n", p.Devices)
	for _, s := range p.Spec.Scripts {
		if s.Priority == protocol.PriorityBefore {
			fmt.Printf("  script:     %s (before) %s\n", s.Name, strings.Join(s.Parameters, " | "))
		}
	}
	for _, pk := range p.Spec.Packages {
		fmt.Printf("  packages:   %s %s", pk.Action, strings.Join(pk.Names, " "))
		fams := make([]string, 0, len(pk.ByFamily))
		for f := range pk.ByFamily {
			fams = append(fams, f)
		}
		sort.Strings(fams)
		for _, f := range fams {
			fmt.Printf(" [%s: %s]", f, strings.Join(pk.ByFamily[f], " "))
		}
		fmt.Println()
	}
	if f := p.Spec.Files; f != nil {
		for _, d := range f.DeleteFiles {
			fmt.Printf("  delete:     %s\n", d)
		}
		for _, k := range f.KillProcesses {
			fmt.Printf("  kill:       %s\n", k)
		}
		if f.Command != "" {
			fmt.Printf("  command:    %s\n", f.Command)
		}
	}
	for _, s := range p.Spec.Scripts {
		if s.Priority != protocol.PriorityBefore {
			fmt.Printf("  script:     %s (after) %s\n", s.Name, strings.Join(s.Parameters, " | "))
		}
	}
	if m := p.Spec.Maintenance; m != nil && m.UpdateInventory {
		fmt.Println("  maintenance: update inventory")
	}
	fmt.Println()
	printRuns("/v1/admin/policies/"+name+"/runs?limit=10", false)
}

func printRuns(path string, output bool) {
	var runs []store.PolicyRun
	call("GET", path, nil, &runs)
	var devs []server.DeviceView
	call("GET", "/v1/admin/devices", nil, &devs)
	host := map[string]string{}
	for _, d := range devs {
		host[d.ID] = d.Hostname
	}
	if len(runs) == 0 {
		fmt.Println("No runs yet.")
		return
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "FINISHED\tDEVICE\tPOLICY\tTRIGGER\tUSER\tSTATUS\tTOOK")
	for _, r := range runs {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.FinishedAt.Local().Format("2006-01-02 15:04:05"), dash(host[r.DeviceID]), r.Policy, r.Trigger, dash(r.User), r.Status, r.FinishedAt.Sub(r.StartedAt).Round(time.Second))
		if output {
			w.Flush()
			fmt.Println(indent(r.Output))
		}
	}
	w.Flush()
}

func indent(s string) string {
	s = strings.TrimRight(s, "\n")
	return "    " + strings.ReplaceAll(s, "\n", "\n    ")
}

func policyRuns(args []string) {
	fs := flag.NewFlagSet("policy runs", flag.ExitOnError)
	device := fs.String("device", "", "only this device (ID)")
	output := fs.Bool("output", false, "print each run's output")
	limit := fs.Int("limit", 20, "how many runs")
	fs.Parse(args)
	if fs.NArg() > 1 || (fs.NArg() == 0 && *device == "") {
		die("usage: mdmctl policy runs [NAME] [--device ID] [--output] [--limit N]")
	}
	q := "?limit=" + strconv.Itoa(*limit)
	if fs.NArg() == 1 {
		if *device != "" {
			q += "&device=" + *device
		}
		printRuns("/v1/admin/policies/"+fs.Arg(0)+"/runs"+q, *output)
		return
	}
	printRuns("/v1/admin/devices/"+*device+"/policy-runs"+q, *output)
}

func policyFlush(args []string) {
	fs := flag.NewFlagSet("policy flush", flag.ExitOnError)
	device := fs.String("device", "", "flush one device (ID or hostname); default every device")
	if len(args) == 0 {
		die("usage: mdmctl policy flush NAME [--device ID]")
	}
	name := args[0]
	fs.Parse(args[1:])
	call("POST", "/v1/admin/policies/"+name+"/flush", server.FlushRequest{Device: *device}, nil)
	if *device == "" {
		fmt.Printf("Flushed %s on every device: it runs again where its frequency allows.\n", name)
	} else {
		fmt.Printf("Flushed %s on %s.\n", name, *device)
	}
}
