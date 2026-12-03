package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mr-mish/linux-mdm/internal/declaration"
	"github.com/mr-mish/linux-mdm/internal/plugins/packages"
	"github.com/mr-mish/linux-mdm/internal/protocol"
	"github.com/mr-mish/linux-mdm/internal/signing"
	"github.com/mr-mish/linux-mdm/internal/sys"
)

const (
	filePolicyLedger = "policy-ledger.json"
	// maxRunOutput caps what one policy run reports.
	maxRunOutput = 64 << 10
	// enrollmentWindow is how long after enrollment a policy that first
	// reaches the device still runs on the enrollment trigger. Smart
	// groups need the first inventory before they match, so policies
	// scoped to them arrive a little after enrollment.
	enrollmentWindow = 24 * time.Hour
	// watchEvery is how often the agent looks for logins and network
	// changes.
	watchEvery     = 5 * time.Second
	defaultCheckIn = 15 * time.Minute
)

// policyLedger is the agent's record of policy runs, used for execution
// frequencies. It survives restarts.
type policyLedger struct {
	BootID   string                  `json:"boot_id,omitempty"`
	Policies map[string]*ledgerEntry `json:"policies"`
}

type ledgerEntry struct {
	// ResetAt is the server flush this entry reflects.
	ResetAt     int64                `json:"reset_at,omitempty"`
	LastSuccess time.Time            `json:"last_success,omitzero"`
	Users       map[string]time.Time `json:"users,omitempty"`
	Enrollment  bool                 `json:"enrollment,omitempty"`
}

// policyState is the engine's policy runner state.
type policyState struct {
	mu     sync.Mutex // serialises policy runs
	ledger *policyLedger
	kick   chan struct{}
	events chan string // custom events queued while a run is going
}

// policies returns the policies in the current bundle, by name.
func (e *Engine) policies() []policyItem {
	b := e.Current()
	if b == nil {
		return nil
	}
	var out []policyItem
	for _, it := range b.Items {
		if it.Type != declaration.TypeManagement {
			continue
		}
		var p protocol.PolicyDeclaration
		if json.Unmarshal(it.Payload, &p) == nil && p.Kind == protocol.KindPolicy {
			out = append(out, policyItem{version: it.Version, PolicyDeclaration: p})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

type policyItem struct {
	version uint64
	protocol.PolicyDeclaration
}

func (e *Engine) loadLedger() *policyLedger {
	if e.pol.ledger != nil {
		return e.pol.ledger
	}
	l := &policyLedger{}
	if err := signing.ReadJSON(filepath.Join(e.Dir, filePolicyLedger), l); err != nil && !errors.Is(err, os.ErrNotExist) {
		e.Log.Warn("policy ledger unreadable; starting a new one", "err", err)
	}
	if l.Policies == nil {
		l.Policies = map[string]*ledgerEntry{}
	}
	e.pol.ledger = l
	return l
}

func (e *Engine) saveLedger() {
	if err := signing.WriteJSON(filepath.Join(e.Dir, filePolicyLedger), e.pol.ledger, 0o600); err != nil {
		e.Log.Error("save policy ledger", "err", err)
	}
}

// entry returns a policy's ledger entry, cleared if the server flushed
// the policy since.
func (l *policyLedger) entry(p *policyItem) *ledgerEntry {
	en := l.Policies[p.Name]
	if en == nil || en.ResetAt < p.ResetAt {
		en = &ledgerEntry{ResetAt: p.ResetAt, Enrollment: en != nil && en.Enrollment}
		l.Policies[p.Name] = en
	}
	return en
}

// due reports whether a policy may run now for user, and if not, why.
func due(p *policyItem, en *ledgerEntry, user string, now time.Time) (bool, string) {
	since := func(d time.Duration) (bool, string) {
		if en.LastSuccess.IsZero() || now.Sub(en.LastSuccess) >= d {
			return true, ""
		}
		return false, "ran " + en.LastSuccess.Format(time.RFC3339)
	}
	switch p.Frequency {
	case protocol.FrequencyOngoing:
		return true, ""
	case protocol.FrequencyOncePerComputer:
		if en.LastSuccess.IsZero() {
			return true, ""
		}
		return false, "already ran on this computer"
	case protocol.FrequencyOncePerUserPerComputer, protocol.FrequencyOncePerUser:
		if user == "" {
			return false, "no user is logged in"
		}
		if _, ok := en.Users[user]; ok {
			return false, "already ran for " + user
		}
		if p.Frequency == protocol.FrequencyOncePerUser && slices.Contains(p.DoneUsers, user) {
			return false, "already ran for " + user + " on another computer"
		}
		return true, ""
	case protocol.FrequencyDaily:
		return since(24 * time.Hour)
	case protocol.FrequencyWeekly:
		return since(7 * 24 * time.Hour)
	case protocol.FrequencyMonthly:
		return since(30 * 24 * time.Hour)
	}
	return false, "unknown frequency " + p.Frequency
}

// FirePolicies runs the policies that trigger matches and that are due.
// trigger is one of the protocol.Trigger values; event names a custom
// event; user is the user the trigger is about (login), if any. It
// returns the runs, which are also queued for the next status report.
func (e *Engine) FirePolicies(ctx context.Context, trigger, event, user string) []protocol.PolicyRun {
	e.pol.mu.Lock()
	defer e.pol.mu.Unlock()
	return e.firePolicies(ctx, trigger, event, user, nil)
}

// firePolicies does the work of FirePolicies with pol.mu held. only, if
// set, picks which of the matching policies to consider.
func (e *Engine) firePolicies(ctx context.Context, trigger, event, user string, only func(*policyItem, *ledgerEntry) bool) []protocol.PolicyRun {
	e.runMu.Lock()
	stopped := e.stopped
	e.runMu.Unlock()
	if stopped {
		return nil
	}
	l := e.loadLedger()
	if user == "" && e.ConsoleUser != nil {
		user = e.ConsoleUser()
	}
	var runs []protocol.PolicyRun
	for _, p := range e.policies() {
		if !slices.Contains(p.Triggers, trigger) || (trigger == protocol.TriggerCustom && p.CustomEvent != event) {
			continue
		}
		en := l.entry(&p)
		if only != nil && !only(&p, en) {
			continue
		}
		now := time.Now()
		if ok, why := due(&p, en, user, now); !ok {
			e.Log.Debug("policy not due", "policy", p.Name, "trigger", trigger, "reason", why)
			continue
		}
		e.Log.Info("running policy", "policy", p.Name, "trigger", trigger, "user", user)
		run := e.runPolicy(ctx, &p, trigger, user)
		e.Log.Info("policy finished", "policy", p.Name, "status", run.Status)
		if run.Status == protocol.RunSucceeded {
			en.LastSuccess = time.Unix(run.FinishedAt, 0)
			if user != "" {
				if en.Users == nil {
					en.Users = map[string]time.Time{}
				}
				en.Users[user] = en.LastSuccess
			}
		}
		runs = append(runs, run)
	}
	e.saveLedger()
	if len(runs) > 0 {
		e.mu.Lock()
		e.pending = mergeReports(e.pending, &protocol.StatusReport{PolicyRuns: runs})
		e.mu.Unlock()
		select {
		case e.ready <- struct{}{}:
		default:
		}
	}
	return runs
}

// runLog collects a policy run's output, capped at maxRunOutput.
type runLog struct {
	b      strings.Builder
	failed bool
}

func (r *runLog) printf(format string, a ...any) {
	if r.b.Len() >= maxRunOutput {
		return
	}
	s := fmt.Sprintf(format, a...)
	if room := maxRunOutput - r.b.Len(); len(s) > room {
		s = s[:room] + "\n[output truncated]\n"
	}
	r.b.WriteString(s)
}

func (r *runLog) fail(format string, a ...any) {
	r.failed = true
	r.printf("ERROR: "+format+"\n", a...)
}

// runPolicy runs one policy's payloads in Jamf's order: scripts set to
// "before", packages, files and processes, scripts set to "after", then
// maintenance. A failed step marks the run failed; later steps still run.
func (e *Engine) runPolicy(ctx context.Context, p *policyItem, trigger, user string) protocol.PolicyRun {
	started := time.Now()
	var log runLog
	facts := e.Facts()
	osID, _ := facts["os.id"].(string)
	hostname, _ := facts["device.hostname"].(string)
	if hostname == "" {
		hostname, _ = os.Hostname()
	}

	scripts := func(priority string) {
		for _, s := range p.Scripts {
			if s.Priority != priority {
				continue
			}
			if len(s.OSIDs) > 0 && !slices.Contains(s.OSIDs, osID) {
				log.printf("== Script %s skipped: it is limited to %s, this device is %s\n", s.Name, strings.Join(s.OSIDs, ", "), osID)
				continue
			}
			timeout := time.Duration(s.TimeoutSeconds) * time.Second
			if timeout <= 0 {
				timeout = 10 * time.Minute
			}
			args := []string{"/", hostname, user}
			for i := 0; i < 8; i++ {
				v := ""
				if i < len(s.Parameters) {
					v = s.Parameters[i]
				}
				args = append(args, v)
			}
			log.printf("== Script %s (%s)\n", s.Name, s.Priority)
			out, err := execScript(ctx, e.Dir, s.Body, args, timeout, true)
			log.printf("%s", out)
			if out != "" && !strings.HasSuffix(out, "\n") {
				log.printf("\n")
			}
			if err != nil {
				log.fail("script %s: %v", s.Name, err)
			} else {
				log.printf("Script %s exited 0\n", s.Name)
			}
		}
	}

	scripts(protocol.PriorityBefore)

	if len(p.Packages) > 0 {
		m := packages.NewManager(e.host())
		for _, pk := range p.Packages {
			names := append(slices.Clone(pk.Names), pk.ByFamily[m.Family]...)
			if len(names) == 0 {
				continue
			}
			log.printf("== Packages: %s %s\n", pk.Action, strings.Join(names, " "))
			if err := m.Supported(); err != nil {
				log.fail("packages: %v", err)
				continue
			}
			var err error
			switch pk.Action {
			case "install":
				var missing []string
				for _, n := range names {
					if !m.Installed(ctx, n) {
						missing = append(missing, n)
					}
				}
				if len(missing) == 0 {
					log.printf("Already installed\n")
					continue
				}
				err = m.Install(ctx, missing...)
			case "remove":
				var present []string
				for _, n := range names {
					if m.Installed(ctx, n) {
						present = append(present, n)
					}
				}
				if len(present) == 0 {
					log.printf("Not installed\n")
					continue
				}
				err = m.Remove(ctx, present...)
			default:
				err = fmt.Errorf("unknown action %q", pk.Action)
			}
			if err != nil {
				log.fail("packages: %v", err)
			} else {
				log.printf("Done\n")
			}
		}
	}

	if f := p.Files; f != nil {
		for _, path := range f.DeleteFiles {
			log.printf("== Delete %s\n", path)
			if !filepath.IsAbs(path) || filepath.Clean(path) == "/" {
				log.fail("refusing to delete %q", path)
				continue
			}
			if err := os.RemoveAll(e.host().Path(path)); err != nil {
				log.fail("delete %s: %v", path, err)
			}
		}
		for _, name := range f.KillProcesses {
			log.printf("== Kill process %s\n", name)
			if _, err := e.host().Run(ctx, nil, "pkill", "-x", name); err != nil {
				var ee *sys.ExitError
				if errors.As(err, &ee) && ee.Code == 1 {
					log.printf("No process named %s\n", name)
				} else {
					log.fail("pkill %s: %v", name, err)
				}
			}
		}
		if f.Command != "" {
			log.printf("== Command: %s\n", f.Command)
			out, err := execScript(ctx, e.Dir, "#!/bin/sh\n"+f.Command+"\n", nil, 10*time.Minute, true)
			log.printf("%s", out)
			if out != "" && !strings.HasSuffix(out, "\n") {
				log.printf("\n")
			}
			if err != nil {
				log.fail("command: %v", err)
			}
		}
	}

	scripts(protocol.PriorityAfter)

	if p.Maintenance != nil && p.Maintenance.UpdateInventory {
		log.printf("== Update inventory\n")
		e.rerunAttrs.Store(true)
		e.mu.Lock()
		e.needFull = true
		e.mu.Unlock()
		e.Kick()
	}

	status := protocol.RunSucceeded
	if log.failed {
		status = protocol.RunFailed
	}
	return protocol.PolicyRun{
		Policy: p.Name, Version: p.version, Trigger: trigger, User: user, Status: status,
		Output: log.b.String(), StartedAt: started.Unix(), FinishedAt: time.Now().Unix(),
	}
}

func (e *Engine) host() sys.Host {
	if e.Host == nil {
		return sys.Real{}
	}
	return e.Host
}

// checkInInterval is the recurring check-in interval the policies ask
// for (they all carry the server's setting).
func (e *Engine) checkInInterval() time.Duration {
	for _, p := range e.policies() {
		if p.CheckInSeconds > 0 {
			return time.Duration(p.CheckInSeconds) * time.Second
		}
	}
	return defaultCheckIn
}

// QueueEvent asks the policy loop to run a custom event's policies. It is
// for events raised while a policy is running (a script calling
// `mdm-agent policy --event`), which can't wait for that run to end.
func (e *Engine) QueueEvent(event string) bool {
	select {
	case e.pol.events <- event:
		return true
	default:
		return false
	}
}

// runPolicyLoop fires the trigger sources until ctx ends.
func (e *Engine) runPolicyLoop(ctx context.Context) {
	// Startup: the first loop after a boot. The first boot ID recorded
	// (at enrollment) is not a startup.
	startup := false
	if e.BootID != nil {
		id := e.BootID()
		e.pol.mu.Lock()
		l := e.loadLedger()
		if id != "" && id != l.BootID {
			startup = l.BootID != ""
			l.BootID = id
			e.saveLedger()
		}
		e.pol.mu.Unlock()
	}
	var sessions map[string]string
	if e.Sessions != nil {
		sessions = e.Sessions()
	}
	netState, netPending := "", ""
	if e.NetState != nil {
		netState = e.NetState()
	}

	// The first check-in comes soon after start, spread out so a fleet
	// that restarts together doesn't run everything at once.
	interval := e.checkInInterval()
	nextCheckIn := time.Now().Add(rand.N(min(interval, time.Minute)) + 10*time.Second)
	watch := time.NewTicker(watchEvery)
	defer watch.Stop()
	for {
		if e.Current() != nil {
			if startup {
				startup = false
				e.FirePolicies(ctx, protocol.TriggerStartup, "", "")
			}
			e.fireEnrollment(ctx)
			if time.Now().After(nextCheckIn) {
				e.FirePolicies(ctx, protocol.TriggerCheckIn, "", "")
				interval = e.checkInInterval()
				nextCheckIn = time.Now().Add(interval)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-e.pol.kick:
		case ev := <-e.pol.events:
			if ev == "" {
				e.FirePolicies(ctx, protocol.TriggerCheckIn, "", "")
			} else {
				e.FirePolicies(ctx, protocol.TriggerCustom, ev, "")
			}
		case <-watch.C:
			if e.Sessions != nil {
				now := e.Sessions()
				var users []string
				for id, u := range now {
					if _, ok := sessions[id]; !ok && u != "" {
						users = append(users, u)
					}
				}
				sessions = now
				sort.Strings(users)
				for _, u := range slices.Compact(users) {
					e.FirePolicies(ctx, protocol.TriggerLogin, "", u)
				}
			}
			if e.NetState != nil {
				// Fire once the new state has held for one tick, so a
				// flapping link or DHCP renewal fires once.
				st := e.NetState()
				switch {
				case st == netState:
					netPending = ""
				case st == netPending:
					netState, netPending = st, ""
					e.FirePolicies(ctx, protocol.TriggerNetwork, "", "")
				default:
					netPending = st
				}
			}
			if interval != e.checkInInterval() {
				interval = e.checkInInterval()
				nextCheckIn = time.Now().Add(rand.N(interval/4 + 1))
			}
		}
	}
}

// fireEnrollment runs enrollment-triggered policies that reached the
// device within enrollmentWindow of enrolling and haven't run for it.
func (e *Engine) fireEnrollment(ctx context.Context) {
	if e.EnrolledAt.IsZero() || time.Since(e.EnrolledAt) > enrollmentWindow {
		return
	}
	pending := false
	for _, p := range e.policies() {
		if slices.Contains(p.Triggers, protocol.TriggerEnrollment) {
			pending = true
			break
		}
	}
	if !pending {
		return
	}
	e.pol.mu.Lock()
	defer e.pol.mu.Unlock()
	marked := map[string]bool{}
	e.firePolicies(ctx, protocol.TriggerEnrollment, "", "", func(p *policyItem, en *ledgerEntry) bool {
		if en.Enrollment {
			return false
		}
		en.Enrollment = true
		marked[p.Name] = true
		return true
	})
	if len(marked) > 0 {
		e.saveLedger()
	}
}
