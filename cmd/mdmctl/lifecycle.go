package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/mr-mish/linux-mdm/internal/server"
	"github.com/mr-mish/linux-mdm/internal/store"
)

// Device and user lifecycles: Lost mode, assignments, pre-staging, user
// states and the lifecycle settings.

const lifecycleUsage = `
lifecycles (see docs/people/lifecycle.md):
  devices lost DEVICE_ID [--message TEXT] [--phone NUMBER]   turn Lost mode on
  devices found DEVICE_ID                        turn Lost mode off
  devices assign DEVICE_ID USER|none             set the device's user (ID, user name or email)
  devices set DEVICE_ID [--ownership company|personal|shared] [--asset-tag TAG]
  devices review-done DEVICE_ID                  clear a "needs review" flag
  devices delete DEVICE_ID                       delete a retired, revoked or replaced device record
  devices history DEVICE_ID                      the device's timeline, earlier records of the machine included
  devices import-assignments FILE.csv [--dry-run]   columns: device,user,ownership,asset_tag
  prestage list
  prestage add [--serial S] [--machine-id M] [--hostname H] [--user U] [--ownership O] [--asset-tag T] [--group G ...] [--note TEXT]
  prestage import FILE.csv [--dry-run]           columns: serial,machine_id,hostname,user,ownership,asset_tag,groups,note
  prestage delete ID
  users list
  users invite USER                              print a one-time link to set a console password
  users suspend USER | users activate USER | users deprovision USER
  users history USER
  lifecycle show
  lifecycle set [--inactive-days N] [--offboarding none|flag|lost_mode|retire] [--lost-message TEXT]
                [--lost-phone NUMBER] [--reenroll-keep-user true|false] [--auto-assign true|false]
`

// lifecycleCommand runs a lifecycle command and reports whether it knew it.
func lifecycleCommand(cmd, sub string, args []string) bool {
	switch cmd + " " + sub {
	case "devices lost":
		fs := flag.NewFlagSet("devices lost", flag.ExitOnError)
		msg := fs.String("message", "", "text shown on screen (default: the lifecycle setting)")
		phone := fs.String("phone", "", "phone number shown on screen")
		id := oneArg(fs, args, "mdmctl devices lost DEVICE_ID [--message TEXT] [--phone NUMBER]")
		var c store.Command
		call("POST", "/v1/admin/devices/"+id+"/actions", server.ActionRequest{Action: store.ActionLostMode, Message: *msg, Phone: *phone}, &c)
		fmt.Printf("Lost mode is on for %s (%s, %s).\n", id, c.ID, c.State)
	case "devices found":
		id := oneArg(nil, args, "mdmctl devices found DEVICE_ID")
		var c store.Command
		call("POST", "/v1/admin/devices/"+id+"/actions", server.ActionRequest{Action: store.ActionClearLostMode}, &c)
		fmt.Printf("Lost mode is off for %s (%s, %s).\n", id, c.ID, c.State)
	case "devices assign":
		if len(args) != 2 {
			die("usage: mdmctl devices assign DEVICE_ID USER|none")
		}
		uid := ""
		if args[1] != "none" {
			uid = findUser(args[1]).ID
		}
		call("PUT", "/v1/admin/devices/"+args[0]+"/user", server.DeviceUserRequest{UserID: uid}, nil)
		fmt.Printf("Assigned %s to %s.\n", args[0], args[1])
	case "devices set":
		fs := flag.NewFlagSet("devices set", flag.ExitOnError)
		own := fs.String("ownership", "", "company, personal or shared")
		tag := fs.String("asset-tag", "\x00", "asset tag")
		id := oneArg(fs, args, "mdmctl devices set DEVICE_ID [--ownership O] [--asset-tag T]")
		var req server.DeviceDetailsRequest
		if *own != "" {
			req.Ownership = own
		}
		if *tag != "\x00" {
			req.AssetTag = tag
		}
		var v server.DeviceView
		call("PUT", "/v1/admin/devices/"+id+"/details", req, &v)
		fmt.Printf("%s: ownership %s, asset tag %q.\n", id, v.Ownership, v.AssetTag)
	case "devices review-done":
		id := oneArg(nil, args, "mdmctl devices review-done DEVICE_ID")
		call("DELETE", "/v1/admin/devices/"+id+"/review", nil, nil)
		fmt.Printf("Cleared the review flag on %s.\n", id)
	case "devices delete":
		id := oneArg(nil, args, "mdmctl devices delete DEVICE_ID")
		call("DELETE", "/v1/admin/devices/"+id, nil, nil)
		fmt.Printf("Deleted %s. Its history stays in the audit log.\n", id)
	case "devices history":
		id := oneArg(nil, args, "mdmctl devices history DEVICE_ID")
		var tl server.TimelineView
		call("GET", "/v1/admin/devices/"+id+"/timeline", nil, &tl)
		printTimeline(tl)
	case "devices import-assignments":
		importCSV("/v1/admin/assignments/import", args, "mdmctl devices import-assignments FILE.csv [--dry-run]")
	case "prestage list":
		var list []server.PrestageView
		call("GET", "/v1/admin/prestage", nil, &list)
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tSTATE\tSERIAL\tMACHINE ID\tHOSTNAME\tUSER\tOWNERSHIP\tASSET TAG\tGROUPS\tDEVICE")
		for _, x := range list {
			user := ""
			if x.Owner != nil {
				user = x.Owner.UserName
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", x.ID, x.State, x.Serial, x.MachineID, x.Hostname, user, x.Ownership, x.AssetTag, strings.Join(x.Groups, ","), x.ClaimedBy)
		}
		w.Flush()
	case "prestage add":
		fs := flag.NewFlagSet("prestage add", flag.ExitOnError)
		var req server.PrestageRequest
		fs.StringVar(&req.Serial, "serial", "", "hardware serial number")
		fs.StringVar(&req.MachineID, "machine-id", "", "/etc/machine-id")
		fs.StringVar(&req.Hostname, "hostname", "", "hostname")
		fs.StringVar(&req.User, "user", "", "user ID, user name or email")
		fs.StringVar(&req.Ownership, "ownership", "", "company, personal or shared")
		fs.StringVar(&req.AssetTag, "asset-tag", "", "asset tag")
		fs.StringVar(&req.Note, "note", "", "note")
		fs.Func("group", "static device group (repeat)", func(v string) error { req.Groups = append(req.Groups, v); return nil })
		fs.Parse(args)
		var x server.PrestageView
		call("POST", "/v1/admin/prestage", req, &x)
		fmt.Printf("Pre-staged %s. The first device that enrolls with a matching serial, machine ID or hostname gets it.\n", x.ID)
	case "prestage import":
		importCSV("/v1/admin/prestage/import", args, "mdmctl prestage import FILE.csv [--dry-run]")
	case "prestage delete":
		id := oneArg(nil, args, "mdmctl prestage delete ID")
		call("DELETE", "/v1/admin/prestage/"+id, nil, nil)
		fmt.Printf("Deleted %s.\n", id)
	case "users list":
		var us []server.UserView
		call("GET", "/v1/admin/users", nil, &us)
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "USER\tNAME\tEMAIL\tSTATE\tROLE\tSOURCE\tDEVICES")
		for _, u := range us {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%d\n", u.UserName, u.DisplayName, u.Email, u.State, u.EffectiveRole, u.Source, len(u.Devices))
		}
		w.Flush()
	case "users invite":
		u := findUser(oneArg(nil, args, "mdmctl users invite USER"))
		var inv server.InviteResponse
		call("POST", "/v1/admin/users/"+u.ID+"/invite", nil, &inv)
		fmt.Printf("Send this link to %s (works once, until %s):\n%s\n", u.UserName, inv.ExpiresAt.Local().Format("2006-01-02 15:04"), inv.URL)
	case "users suspend", "users activate", "users deprovision":
		u := findUser(oneArg(nil, args, "mdmctl users "+sub+" USER"))
		var v server.UserView
		call("POST", "/v1/admin/users/"+u.ID+"/"+sub, nil, &v)
		fmt.Printf("%s is now %s.\n", v.UserName, v.State)
	case "users history":
		u := findUser(oneArg(nil, args, "mdmctl users history USER"))
		var tl server.TimelineView
		call("GET", "/v1/admin/users/"+u.ID+"/timeline", nil, &tl)
		printTimeline(tl)
	case "lifecycle show":
		var l server.LifecycleSettings
		call("GET", "/v1/admin/settings/lifecycle", nil, &l)
		printLifecycle(l)
	case "lifecycle set":
		fs := flag.NewFlagSet("lifecycle set", flag.ExitOnError)
		days := fs.Int("inactive-days", -1, "days without a check-in before a device is inactive (0 = off)")
		off := fs.String("offboarding", "", "none, flag, lost_mode or retire")
		msg := fs.String("lost-message", "\x00", "default Lost mode message")
		phone := fs.String("lost-phone", "\x00", "default Lost mode phone number")
		keep := fs.String("reenroll-keep-user", "", "true or false")
		auto := fs.String("auto-assign", "", "true or false")
		fs.Parse(args)
		body := map[string]any{}
		if *days >= 0 {
			body["inactive_days"] = *days
		}
		if *off != "" {
			body["offboarding"] = *off
		}
		if *msg != "\x00" {
			body["lost_message"] = *msg
		}
		if *phone != "\x00" {
			body["lost_phone"] = *phone
		}
		switch *keep {
		case "":
		case "true", "false":
			body["reenroll_keep_user"] = *keep == "true"
		default:
			die("--reenroll-keep-user must be true or false")
		}
		switch *auto {
		case "":
		case "true", "false":
			body["auto_assign"] = *auto == "true"
		default:
			die("--auto-assign must be true or false")
		}
		var l server.LifecycleSettings
		call("PUT", "/v1/admin/settings/lifecycle", body, &l)
		printLifecycle(l)
	default:
		return false
	}
	return true
}

// oneArg parses flags (if fs is set) and returns the one positional argument.
func oneArg(fs *flag.FlagSet, args []string, usage string) string {
	var pos []string
	if fs != nil {
		// Allow the ID before the flags.
		if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
			pos, args = append(pos, args[0]), args[1:]
		}
		fs.Parse(args)
		pos = append(pos, fs.Args()...)
	} else {
		pos = args
	}
	if len(pos) != 1 {
		die("usage: %s", usage)
	}
	return pos[0]
}

// findUser resolves a user ID, user name or email.
func findUser(ref string) server.UserView {
	var us []server.UserView
	call("GET", "/v1/admin/users", nil, &us)
	for _, u := range us {
		if u.ID == ref || strings.EqualFold(u.UserName, ref) || (u.Email != "" && strings.EqualFold(u.Email, ref)) {
			return u
		}
	}
	die("no user %q", ref)
	return server.UserView{}
}

func importCSV(path string, args []string, usage string) {
	dry := false
	var pos []string
	for _, a := range args {
		if a == "--dry-run" {
			dry = true
		} else {
			pos = append(pos, a)
		}
	}
	if len(pos) != 1 {
		die("usage: %s", usage)
	}
	data, err := os.ReadFile(pos[0])
	if err != nil {
		die("%v", err)
	}
	var res server.ImportResult
	call("POST", path, server.ImportRequest{CSV: string(data), DryRun: dry}, &res)
	for _, r := range res.Rows {
		if !r.OK {
			fmt.Printf("line %d: %s\n", r.Line, r.Error)
		}
	}
	verb := "Imported"
	if dry {
		verb = "Dry run: would import"
	}
	fmt.Printf("%s %d row(s); %d failed.\n", verb, res.Done, res.Failed)
	if res.Failed > 0 {
		os.Exit(1)
	}
}

func printTimeline(tl server.TimelineView) {
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "TIME\tACTOR\tEVENT\tTARGET\tDETAIL")
	for _, e := range tl.Events {
		detail := string(e.Detail)
		if detail == "{}" || detail == "null" {
			detail = ""
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", e.At.Local().Format(time.DateTime), e.Actor, e.Action, e.Target, detail)
	}
	w.Flush()
}

func printLifecycle(l server.LifecycleSettings) {
	fmt.Printf("inactive after:       %d days (0 = off)\noffboarding:          %s\nlost message:         %s\nlost phone:           %s\nre-enroll keeps user: %v\nauto-assign:          %v\n",
		l.InactiveDays, l.Offboarding, l.LostMessage, l.LostPhone, l.ReenrollKeepUser, l.AutoAssign)
}
