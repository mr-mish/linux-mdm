// Command mdm-agent is the linux-mdm device agent.
//
//	mdm-agent enroll <enrollment-string>   enroll this device
//	mdm-agent run                          connect and stay connected
//	mdm-agent status                       show enrollment details
//	mdm-agent policy [--event NAME]        run policies now
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/mr-mish/linux-mdm/internal/agent"
	"github.com/mr-mish/linux-mdm/internal/osinfo"
	"github.com/mr-mish/linux-mdm/internal/protocol"
	"github.com/mr-mish/linux-mdm/internal/signing"
	"github.com/mr-mish/linux-mdm/internal/version"
)

func usage() {
	fmt.Fprintf(os.Stderr, `usage: mdm-agent [--state-dir DIR] <command>

commands:
  enroll <enrollment-string>  enroll this device with a server
  run                         connect to the server and stay connected
  status                      show this device's enrollment
  policy [--event NAME] [-v]  run check-in policies now, or those for a custom event
  self-service [open|list|run NAME|install NAME|remove NAME]
                              what IT offers you: open the page (default), list it,
                              run a task, or install or remove optional settings
  version                     print the agent version
`)
	os.Exit(2)
}

func envDuration(name string, def time.Duration) time.Duration {
	if v := os.Getenv(name); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d >= 10*time.Second {
			return d
		}
	}
	return def
}

func main() {
	stateDir := flag.String("state-dir", agent.DefaultStateDir, "agent state directory")
	debug := flag.Bool("debug", false, "debug logging")
	interval := flag.Duration("interval", envDuration("MDM_RECONCILE_INTERVAL", 5*time.Minute), "how often to re-check the device for drift (MDM_RECONCILE_INTERVAL)")
	flag.Usage = usage
	flag.Parse()
	if flag.NArg() < 1 {
		usage()
	}
	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch flag.Arg(0) {
	case "enroll":
		if flag.NArg() != 2 {
			usage()
		}
		var e *agent.Enrollment
		e, err = agent.Enroll(ctx, flag.Arg(1), *stateDir, osinfo.Collect())
		if err == nil {
			fmt.Printf("Enrolled as %s (tenant %s).\nStart the agent with: systemctl enable --now mdm-agent\n", e.DeviceID, e.TenantID)
		}
	case "run":
		var id *agent.Identity
		id, err = agent.LoadIdentity(*stateDir)
		if err == nil {
			var a *agent.Agent
			if a, err = agent.NewDefault(id, *stateDir, *interval, log); err == nil {
				err = a.Run(ctx)
				if errors.Is(err, agent.ErrRetired) {
					log.Info("this device was retired; the agent will not start again until it is re-enrolled")
					err = nil
				}
				if errors.Is(err, agent.ErrRevoked) {
					// Restarting can't help: stop for good (the unit doesn't
					// restart on this exit code) and let enroll start over.
					if merr := agent.MarkRevoked(*stateDir); merr != nil {
						log.Warn("could not mark the enrollment revoked", "err", merr)
					}
					log.Error("the server revoked this device; the agent stops. Enroll it again with a new enrollment string: sudo mdm-agent enroll STRING && sudo systemctl restart mdm-agent")
					os.Exit(exitRevoked)
				}
			}
		}
	case "status":
		var e agent.Enrollment
		err = signing.ReadJSON(*stateDir+"/enrollment.json", &e)
		if errors.Is(err, os.ErrNotExist) {
			err = agent.ErrNotEnrolled
		}
		if err == nil {
			fmt.Printf("device_id:  %s\ntenant_id:  %s\nserver:     %s\ngateway:    %s\nroot_key:   %s\n",
				e.DeviceID, e.TenantID, e.ServerURL, e.GatewayURL, signing.KeyID(e.RootPublic))
		}
	case "policy":
		err = runPolicy(ctx, *stateDir, flag.Args()[1:])
	case "self-service":
		err = selfService(ctx, flag.Args()[1:])
	case "version":
		fmt.Println(version.Version)
	default:
		usage()
	}
	if err != nil {
		log.Error(err.Error())
		os.Exit(1)
	}
}

// exitRevoked is the exit code for a revoked device. The systemd unit
// lists it in RestartPreventExitStatus.
const exitRevoked = 3

// runPolicy asks the running agent to run policies, like `jamf policy`.
func runPolicy(ctx context.Context, dir string, args []string) error {
	fs := flag.NewFlagSet("policy", flag.ExitOnError)
	event := fs.String("event", "", "run the policies for this custom event instead of the check-in policies")
	verbose := fs.Bool("v", false, "print each policy's output")
	_ = fs.Parse(args)
	ctx, cancel := context.WithTimeout(ctx, 2*time.Hour)
	defer cancel()
	resp, err := agent.SendControl(ctx, dir, agent.ControlRequest{Event: *event})
	if err != nil {
		return err
	}
	if resp.Queued {
		fmt.Println("Another policy is running; these policies run when it finishes.")
		return nil
	}
	if len(resp.Runs) == 0 {
		fmt.Println("No policies were due.")
		return nil
	}
	failed := 0
	for _, r := range resp.Runs {
		fmt.Printf("%s: %s\n", r.Policy, r.Status)
		if *verbose || r.Status != "succeeded" {
			fmt.Println(r.Output)
		}
		if r.Status != "succeeded" {
			failed++
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d policies failed", failed, len(resp.Runs))
	}
	return nil
}

// selfService talks to the running agent's Self Service socket. It works
// for any user; the agent knows who is asking.
func selfService(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("self-service", flag.ExitOnError)
	sock := fs.String("socket", agent.DefaultSelfServiceSocket, "Self Service socket")
	_ = fs.Parse(args)
	action, name := agent.SelfServiceOpen, ""
	if fs.NArg() > 0 {
		action = fs.Arg(0)
	}
	switch action {
	case agent.SelfServiceOpen, agent.SelfServiceList:
		if fs.NArg() > 1 {
			usage()
		}
	case agent.SelfServiceRun, agent.SelfServiceInstall, agent.SelfServiceRemove:
		if fs.NArg() != 2 {
			usage()
		}
		name = fs.Arg(1)
	default:
		usage()
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Hour)
	defer cancel()
	resp, err := agent.SendSelfService(ctx, *sock, agent.SelfServiceRequest{Action: action, Name: name})
	if err != nil {
		if resp != nil && resp.Run != nil && resp.Run.Output != "" {
			fmt.Print(resp.Run.Output)
		}
		return err
	}
	switch action {
	case agent.SelfServiceOpen:
		if err := exec.Command("xdg-open", resp.URL).Run(); err != nil {
			fmt.Println("Open this link in a browser within two minutes:", resp.URL)
		}
	case agent.SelfServiceList:
		if len(resp.Policies)+len(resp.Profiles) == 0 {
			fmt.Println("Nothing is available in Self Service yet.")
			return nil
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "NAME\tKIND\tSTATE\tDESCRIPTION")
		for _, p := range resp.Policies {
			fmt.Fprintf(w, "%s\ttask\t-\t%s\n", p.Policy, firstLine(p.Description))
		}
		for _, p := range resp.Profiles {
			state := "available"
			switch {
			case p.Pending == agent.SelfServiceInstall:
				state = "installing"
			case p.Pending == agent.SelfServiceRemove:
				state = "removing"
			case p.Installed:
				state = "installed"
			}
			fmt.Fprintf(w, "%s\tsettings\t%s\t%s\n", p.Profile, state, firstLine(p.Description))
		}
		w.Flush()
	case agent.SelfServiceRun:
		fmt.Print(resp.Run.Output)
		if resp.Run.Status != protocol.RunSucceeded {
			return fmt.Errorf("%s failed", name)
		}
		fmt.Printf("%s finished.\n", name)
	default:
		fmt.Println(resp.Message)
	}
	return nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i] + " …"
	}
	return s
}
