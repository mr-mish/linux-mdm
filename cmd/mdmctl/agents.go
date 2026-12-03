package main

import (
	"fmt"
	"os"
	"sort"
	"text/tabwriter"

	"github.com/mr-mish/linux-mdm/internal/server"
	"github.com/mr-mish/linux-mdm/internal/store"
)

// agentsVersions prints the server version, the agent it ships and how
// many devices run each agent version.
func agentsVersions() {
	var v server.VersionsView
	call("GET", "/v1/admin/versions", nil, &v)
	auto := "off"
	if v.AutoUpdate {
		auto = "on"
	}
	fmt.Printf("server:       %s\nagent:        %s\nauto-update:  %s\n", v.ServerVersion, v.Agent.Version, auto)
	for _, p := range v.Agent.Packages {
		fmt.Printf("  %s  %s\n", p.Name, p.SHA256)
	}
	vers := make([]string, 0, len(v.Devices))
	for k := range v.Devices {
		vers = append(vers, k)
	}
	sort.Strings(vers)
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "\nAGENT VERSION\tDEVICES")
	for _, k := range vers {
		fmt.Fprintf(w, "%s\t%d\n", k, v.Devices[k])
	}
	w.Flush()
	if v.Outdated > 0 {
		fmt.Printf("\n%d device(s) run an older agent.", v.Outdated)
		if v.Manual > 0 {
			fmt.Printf(" %d of them can't update themselves: run the install command on them once more.", v.Manual)
		}
		fmt.Println()
	}
}

// agentsUpdate queues an agent update for one device or every outdated one.
func agentsUpdate(args []string) {
	if len(args) != 1 {
		die("usage: mdmctl agents update DEVICE_ID|--all")
	}
	if args[0] == "--all" {
		var r struct {
			Queued  int    `json:"queued"`
			Version string `json:"version"`
		}
		call("POST", "/v1/admin/agent-updates", nil, &r)
		fmt.Printf("Queued %d agent update(s) to %s. Offline devices update when they connect.\n", r.Queued, r.Version)
		return
	}
	var c store.Command
	call("POST", "/v1/admin/devices/"+args[0]+"/actions", server.ActionRequest{Action: store.ActionUpdateAgent}, &c)
	fmt.Printf("Queued an update to %s for %s as %s (%s).\n", c.Version, args[0], c.ID, c.State)
}

func agentsAutoUpdate(args []string) {
	if len(args) != 1 || (args[0] != "on" && args[0] != "off") {
		die("usage: mdmctl agents auto-update on|off")
	}
	call("PUT", "/v1/admin/settings/agent-updates", server.AgentUpdateSettings{AutoUpdate: args[0] == "on"}, nil)
	fmt.Printf("Automatic agent updates are %s.\n", args[0])
}
