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
	"os/signal"
	"syscall"
	"time"

	"github.com/mr-mish/linux-mdm/internal/agent"
	"github.com/mr-mish/linux-mdm/internal/osinfo"
	"github.com/mr-mish/linux-mdm/internal/pki"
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
			pq := e.PQRootKeyID()
			if pq == "" {
				pq = "none yet (ed25519 only until the server sends one)"
			}
			cert := "unknown"
			if id, err := agent.LoadIdentity(*stateDir); err == nil && id.TLSCert.Leaf != nil {
				cert = pki.KeyAlgorithm(id.TLSCert.Leaf)
				if id.PQCA == nil {
					cert += " (moves to ML-DSA-87 once the server has an ML-DSA-87 CA)"
				}
			}
			fmt.Printf("device_id:  %s\ntenant_id:  %s\nserver:     %s\ngateway:    %s\nroot_key:   %s\npq_root:    %s (ML-DSA-87)\ncert:       %s\ncrypto:     %s\n",
				e.DeviceID, e.TenantID, e.ServerURL, e.GatewayURL, signing.KeyID(e.RootPublic), pq, cert, pki.FIPSState())
		}
	case "policy":
		err = runPolicy(ctx, *stateDir, flag.Args()[1:])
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
