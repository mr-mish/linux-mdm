package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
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
	Reboot   []rebootScript          `json:"reboot,omitempty"`
}

type ledgerEntry struct {
	// ResetAt is the server flush this entry reflects.
	ResetAt     int64     `json:"reset_at,omitempty"`
	LastSuccess time.Time `json:"last_success,omitzero"`
	// Failures counts failed runs since the last success. Once the
	// policy's retries are used up, LastFailure counts as a run for the
	// frequency.
	Failures    int       `json:"failures,omitempty"`
	LastFailure time.Time `json:"last_failure,omitzero"`
	// Users are the users the policy ran for (once per user frequencies).
	Users      map[string]time.Time `json:"users,omitempty"`
	Enrollment bool                 `json:"enrollment,omitempty"`
	// DeferredSince is when the user first put the policy off;
	// DeferredUntil is when to ask again.
	DeferredSince time.Time `json:"deferred_since,omitzero"`
	DeferredUntil time.Time `json:"deferred_until,omitzero"`
}

// rebootScript is a script with the "reboot" priority, waiting for the
// next startup.
type rebootScript struct {
	Policy  string                `json:"policy"`
	Version uint64                `json:"version"`
	User    string                `json:"user,omitempty"`
	BootID  string                `json:"boot_id"`
	Script  protocol.PolicyScript `json:"script"`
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

// retrying reports whether a failed policy has retries left.
func retrying(p *policyItem, en *ledgerEntry) bool {
	return en.Failures > 0 && p.Retry != nil && en.Failures <= p.Retry.Attempts
}

// due reports whether a policy may run now for user, and if not, why.
func due(p *policyItem, en *ledgerEntry, user string, now time.Time) (bool, string) {
	if retrying(p, en) {
		return true, ""
	}
	// A failed run with no retries left counts as a run.
	last, verb := en.LastSuccess, "ran"
	if en.Failures > 0 && en.LastFailure.After(last) {
		last, verb = en.LastFailure, "failed"
	}
	since := func(d time.Duration) (bool, string) {
		if last.IsZero() || now.Sub(last) >= d {
			return true, ""
		}
		return false, verb + " " + last.Format(time.RFC3339)
	}
	switch p.Frequency {
	case protocol.FrequencyOngoing:
		return true, ""
	case protocol.FrequencyOncePerComputer:
		if last.IsZero() {
			return true, ""
		}
		if verb == "failed" {
			return false, "failed on this computer; flush the policy to run it again"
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

// NetInfo is what policy network limits look at.
type NetInfo struct {
	Addrs []netip.Addr
	// Wired is true when a wired (Ethernet) interface is up with an
	// address.
	Wired bool
}

// allowed checks a policy's limits: dates, days, hours and network. now
// is in the device's time zone.
func allowed(l *protocol.PolicyLimits, now time.Time, network func() NetInfo) (bool, string) {
	if l == nil {
		return true, ""
	}
	if !l.ActiveFrom.IsZero() && now.Before(l.ActiveFrom) {
		return false, "not active until " + l.ActiveFrom.Local().Format("2006-01-02 15:04")
	}
	if !l.ActiveUntil.IsZero() && !now.Before(l.ActiveUntil) {
		return false, "expired " + l.ActiveUntil.Local().Format("2006-01-02 15:04")
	}
	if len(l.Days) > 0 {
		day := strings.ToLower(now.Weekday().String()[:3])
		if !slices.Contains(l.Days, day) {
			return false, "not allowed on " + now.Weekday().String()
		}
	}
	if l.Start != "" || l.End != "" {
		m := now.Hour()*60 + now.Minute()
		mins := func(s string) int {
			t, _ := time.Parse("15:04", s)
			return t.Hour()*60 + t.Minute()
		}
		in := true
		switch {
		case l.Start != "" && l.End != "" && mins(l.Start) < mins(l.End):
			in = m >= mins(l.Start) && m < mins(l.End)
		case l.Start != "" && l.End != "":
			in = m >= mins(l.Start) || m < mins(l.End)
		case l.Start != "":
			in = m >= mins(l.Start)
		default:
			in = m < mins(l.End)
		}
		if !in {
			return false, fmt.Sprintf("outside the allowed hours (%s to %s)", or(l.Start, "00:00"), or(l.End, "24:00"))
		}
	}
	if l.WiredOnly || len(l.Networks) > 0 {
		if network == nil {
			return false, "network limits can't be checked here"
		}
		n := network()
		if l.WiredOnly && !n.Wired {
			return false, "no wired connection"
		}
		if len(l.Networks) > 0 && !inNetworks(n.Addrs, l.Networks) {
			return false, "not on an allowed network"
		}
	}
	return true, ""
}

func or(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func inNetworks(addrs []netip.Addr, networks []string) bool {
	for _, n := range networks {
		pfx, err := netip.ParsePrefix(n)
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if pfx.Contains(a.Unmap()) {
				return true
			}
		}
	}
	return false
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
	selfService := trigger == protocol.TriggerSelfService
	for _, p := range e.policies() {
		if trigger == protocol.TriggerCustom && p.CustomEvent != event {
			continue
		}
		if selfService && (p.SelfService == nil || p.Name != event) {
			continue
		}
		en := l.entry(&p)
		retryNow := trigger == protocol.TriggerCheckIn && retrying(&p, en) && p.Retry.On == protocol.RetryCheckIn
		if !selfService && !slices.Contains(p.Triggers, trigger) && !retryNow {
			continue
		}
		if only != nil && !only(&p, en) {
			continue
		}
		now := time.Now()
		limits := p.Limits
		if selfService {
			// The user asked for it: frequency, days, hours and network
			// don't apply, the policy's dates do.
			if limits != nil {
				limits = &protocol.PolicyLimits{ActiveFrom: limits.ActiveFrom, ActiveUntil: limits.ActiveUntil}
			}
		} else if ok, why := due(&p, en, user, now); !ok {
			e.Log.Debug("policy not due", "policy", p.Name, "trigger", trigger, "reason", why)
			continue
		}
		if ok, why := allowed(limits, now, e.Network); !ok {
			if selfService {
				runs = append(runs, protocol.PolicyRun{Policy: p.Name, Version: p.version, Trigger: trigger, User: user, Status: protocol.RunFailed,
					Output: "Not run: " + why + "\n", StartedAt: now.Unix(), FinishedAt: now.Unix()})
				continue
			}
			e.Log.Info("policy not run: outside its limits", "policy", p.Name, "trigger", trigger, "reason", why)
			continue
		}
		if !selfService && !e.askUser(ctx, &p, en, user, now) {
			continue
		}
		e.Log.Info("running policy", "policy", p.Name, "trigger", trigger, "user", user, "attempt", en.Failures+1)
		run := e.runPolicy(ctx, &p, trigger, user)
		en.DeferredSince, en.DeferredUntil = time.Time{}, time.Time{}
		if ui := p.UserInteraction; ui != nil && ui.FinishMessage != "" && run.Status == protocol.RunSucceeded && user != "" && e.Prompt != nil {
			e.Prompt.Notify(ctx, user, p.Name, ui.FinishMessage)
		}
		e.Log.Info("policy finished", "policy", p.Name, "status", run.Status)
		finished := time.Unix(run.FinishedAt, 0)
		counts := run.Status == protocol.RunSucceeded
		if counts {
			en.LastSuccess, en.Failures, en.LastFailure = finished, 0, time.Time{}
		} else {
			en.Failures++
			en.LastFailure = finished
			counts = !retrying(&p, en)
			if p.Retry != nil {
				if counts {
					run.Output += fmt.Sprintf("Giving up after %d attempts.\n", en.Failures)
				} else {
					when := "the next time it is triggered"
					if p.Retry.On == protocol.RetryCheckIn {
						when = "at the next check-in"
					}
					run.Output += fmt.Sprintf("Attempt %d of %d failed; trying again %s.\n", en.Failures, p.Retry.Attempts+1, when)
				}
			}
		}
		if counts && user != "" {
			if en.Users == nil {
				en.Users = map[string]time.Time{}
			}
			en.Users[user] = finished
		}
		runs = append(runs, run)
	}
	e.saveLedger()
	e.reportRuns(runs)
	return runs
}

// remindAfter is how long a deferred policy waits before asking again.
const remindAfter = time.Hour

// askTimeout is how long a question waits for an answer.
const askTimeout = 5 * time.Minute

// askUser shows the policy's message to the logged-in user and reports
// whether to run now. A user can put the policy off until its deferral
// time is used up; then it runs after a notice.
func (e *Engine) askUser(ctx context.Context, p *policyItem, en *ledgerEntry, user string, now time.Time) bool {
	ui := p.UserInteraction
	if ui == nil || ui.Message == "" || user == "" || e.Prompt == nil {
		return true
	}
	if now.Before(en.DeferredUntil) {
		e.Log.Debug("policy deferred by the user", "policy", p.Name, "until", en.DeferredUntil)
		return false
	}
	deadline := en.DeferredSince.Add(time.Duration(ui.DeferHours) * time.Hour)
	if ui.DeferHours == 0 || (!en.DeferredSince.IsZero() && !now.Before(deadline)) {
		e.Prompt.Notify(ctx, user, p.Name, ui.Message)
		return true
	}
	if en.DeferredSince.IsZero() {
		deadline = now.Add(time.Duration(ui.DeferHours) * time.Hour)
	}
	msg := ui.Message + "\n\nYou can put this off until " + deadline.Local().Format("Mon 2 Jan 15:04") + "."
	runNow, shown := e.Prompt.Ask(ctx, user, p.Name, msg, "Run now", "Later", askTimeout)
	if !shown || runNow {
		return true
	}
	if en.DeferredSince.IsZero() {
		en.DeferredSince = now
	}
	en.DeferredUntil = now.Add(remindAfter)
	e.Log.Info("user put the policy off", "policy", p.Name, "user", user, "ask_again", en.DeferredUntil)
	return false
}

// reportRuns queues runs for the next status report.
func (e *Engine) reportRuns(runs []protocol.PolicyRun) {
	if len(runs) == 0 {
		return
	}
	e.mu.Lock()
	e.pending = mergeReports(e.pending, &protocol.StatusReport{PolicyRuns: runs})
	e.mu.Unlock()
	select {
	case e.ready <- struct{}{}:
	default:
	}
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
		for _, sc := range p.Scripts {
			if sc.Priority != priority {
				continue
			}
			if priority == protocol.PriorityReboot {
				e.queueReboot(p, sc, user)
				log.printf("== Script %s will run at the next startup\n", sc.Name)
				continue
			}
			e.runScript(ctx, &log, sc, osID, hostname, user)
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
	scripts(protocol.PriorityReboot)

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

// runScript runs one policy script into log.
func (e *Engine) runScript(ctx context.Context, log *runLog, s protocol.PolicyScript, osID, hostname, user string) {
	if len(s.OSIDs) > 0 && !slices.Contains(s.OSIDs, osID) {
		log.printf("== Script %s skipped: it is limited to %s, this device is %s\n", s.Name, strings.Join(s.OSIDs, ", "), osID)
		return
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

// queueReboot keeps a "reboot" script for the next startup. Called with
// pol.mu held.
func (e *Engine) queueReboot(p *policyItem, s protocol.PolicyScript, user string) {
	l := e.loadLedger()
	boot := ""
	if e.BootID != nil {
		boot = e.BootID()
	}
	l.Reboot = slices.DeleteFunc(l.Reboot, func(r rebootScript) bool { return r.Policy == p.Name && r.Script.Name == s.Name })
	l.Reboot = append(l.Reboot, rebootScript{Policy: p.Name, Version: p.version, User: user, BootID: boot, Script: s})
}

// runRebootScripts runs the scripts queued before the current boot, one
// run per policy, reported with the startup trigger.
func (e *Engine) runRebootScripts(ctx context.Context) {
	if e.BootID == nil {
		return
	}
	boot := e.BootID()
	e.pol.mu.Lock()
	defer e.pol.mu.Unlock()
	l := e.loadLedger()
	if boot == "" || !slices.ContainsFunc(l.Reboot, func(r rebootScript) bool { return r.BootID != boot }) {
		return
	}
	facts := e.Facts()
	osID, _ := facts["os.id"].(string)
	hostname, _ := facts["device.hostname"].(string)
	var runs []protocol.PolicyRun
	var keep []rebootScript
	byPolicy := map[string][]rebootScript{}
	var order []string
	for _, r := range l.Reboot {
		if r.BootID == boot {
			keep = append(keep, r)
			continue
		}
		if byPolicy[r.Policy] == nil {
			order = append(order, r.Policy)
		}
		byPolicy[r.Policy] = append(byPolicy[r.Policy], r)
	}
	for _, name := range order {
		started := time.Now()
		var log runLog
		rs := byPolicy[name]
		for _, r := range rs {
			e.Log.Info("running script queued for startup", "policy", name, "script", r.Script.Name)
			e.runScript(ctx, &log, r.Script, osID, hostname, r.User)
		}
		status := protocol.RunSucceeded
		if log.failed {
			status = protocol.RunFailed
		}
		runs = append(runs, protocol.PolicyRun{
			Policy: name, Version: rs[0].Version, Trigger: protocol.TriggerStartup, User: rs[0].User, Status: status,
			Output: log.b.String(), StartedAt: started.Unix(), FinishedAt: time.Now().Unix(),
		})
	}
	l.Reboot = keep
	e.saveLedger()
	e.reportRuns(runs)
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
		e.runRebootScripts(ctx)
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
				if len(users) > 0 {
					// Settings that wait for a login (user.settings) apply now.
					e.Kick()
				}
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
