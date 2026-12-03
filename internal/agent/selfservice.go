package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/mr-mish/linux-mdm/internal/protocol"
)

// DefaultSelfServiceSocket is where users reach Self Service. Any local
// user may connect; the agent knows who from the socket's peer
// credentials.
const DefaultSelfServiceSocket = "/run/linux-mdm/self-service.sock"

// Self Service actions.
const (
	SelfServiceList    = "list"
	SelfServiceRun     = "run"
	SelfServiceInstall = "install"
	SelfServiceRemove  = "remove"
	SelfServiceOpen    = "open"
)

// SelfServiceRequest is a request on the Self Service socket.
type SelfServiceRequest struct {
	Action string `json:"action"`
	Name   string `json:"name,omitempty"`
}

// SelfServicePolicy is a policy offered in Self Service.
type SelfServicePolicy struct {
	Policy string `json:"policy"`
	protocol.SelfService
}

// SelfServiceProfile is a profile offered in Self Service, with a
// request the server hasn't confirmed yet.
type SelfServiceProfile struct {
	protocol.SelfServiceProfile
	// Pending is "install" or "remove" while the server works on it.
	Pending string `json:"pending,omitempty"`
}

// SelfServiceResponse answers a SelfServiceRequest.
type SelfServiceResponse struct {
	Policies []SelfServicePolicy  `json:"policies,omitempty"`
	Profiles []SelfServiceProfile `json:"profiles,omitempty"`
	Run      *protocol.PolicyRun  `json:"run,omitempty"`
	URL      string               `json:"url,omitempty"`
	Message  string               `json:"message,omitempty"`
	Error    string               `json:"error,omitempty"`
}

// selfServiceState holds profile requests the server hasn't answered and
// the local web page.
type selfServiceState struct {
	mu      sync.Mutex
	pending map[string]bool // profile -> install
	web     *ssWeb
	ctx     context.Context // lifetime of the page's server
}

// SelfServiceItems lists what Self Service offers now.
func (e *Engine) SelfServiceItems() ([]SelfServicePolicy, []SelfServiceProfile) {
	var pols []SelfServicePolicy
	for _, p := range e.policies() {
		if p.SelfService != nil {
			pols = append(pols, SelfServicePolicy{Policy: p.Name, SelfService: *p.SelfService})
		}
	}
	sort.SliceStable(pols, func(i, j int) bool {
		return displayName(pols[i].Name, pols[i].Policy) < displayName(pols[j].Name, pols[j].Policy)
	})
	b := e.Current()
	if b == nil {
		return pols, nil
	}
	e.ss.mu.Lock()
	defer e.ss.mu.Unlock()
	var profs []SelfServiceProfile
	for _, o := range b.SelfService {
		sp := SelfServiceProfile{SelfServiceProfile: o}
		if want, ok := e.ss.pending[o.Profile]; ok {
			if want == o.Installed {
				delete(e.ss.pending, o.Profile)
			} else if want {
				sp.Pending = SelfServiceInstall
			} else {
				sp.Pending = SelfServiceRemove
			}
		}
		profs = append(profs, sp)
	}
	return pols, profs
}

func displayName(name, fallback string) string {
	if name != "" {
		return name
	}
	return fallback
}

// RunSelfService runs a Self Service policy for user, waiting for any
// policy that is running.
func (e *Engine) RunSelfService(ctx context.Context, policy, user string) (*protocol.PolicyRun, error) {
	e.pol.mu.Lock()
	defer e.pol.mu.Unlock()
	runs := e.firePolicies(ctx, protocol.TriggerSelfService, policy, user, nil)
	if len(runs) == 0 {
		return nil, fmt.Errorf("there is no Self Service item called %q", policy)
	}
	return &runs[0], nil
}

// RequestProfile asks the server to install or remove a Self Service
// profile for user.
func (e *Engine) RequestProfile(profile string, install bool, user string) error {
	b := e.Current()
	if b == nil || !slices.ContainsFunc(b.SelfService, func(o protocol.SelfServiceProfile) bool { return o.Profile == profile }) {
		return fmt.Errorf("there is no Self Service item called %q", profile)
	}
	e.ss.mu.Lock()
	if e.ss.pending == nil {
		e.ss.pending = map[string]bool{}
	}
	e.ss.pending[profile] = install
	e.ss.mu.Unlock()
	e.mu.Lock()
	e.pending = mergeReports(e.pending, &protocol.StatusReport{SelfService: []protocol.SelfServiceRequest{{Profile: profile, Install: install, User: user}}})
	e.mu.Unlock()
	select {
	case e.ready <- struct{}{}:
	default:
	}
	return nil
}

// ServeSelfService listens on the Self Service socket until ctx ends.
func (e *Engine) ServeSelfService(ctx context.Context, path string) error {
	e.ss.mu.Lock()
	e.ss.ctx = ctx
	e.ss.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	if err := os.Chmod(path, 0o666); err != nil {
		ln.Close()
		return err
	}
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go e.serveSelfServiceConn(ctx, c)
	}
}

// peerUser returns the name of the user on the other end of a Unix socket.
func peerUser(c net.Conn) (string, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return "", errors.New("not a unix socket")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return "", err
	}
	var cred *syscall.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return "", err
	}
	if cerr != nil {
		return "", cerr
	}
	u, err := user.LookupId(strconv.Itoa(int(cred.Uid)))
	if err != nil {
		return strconv.Itoa(int(cred.Uid)), nil
	}
	return u.Username, nil
}

func (e *Engine) serveSelfServiceConn(ctx context.Context, c net.Conn) {
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	var req SelfServiceRequest
	var resp SelfServiceResponse
	who, err := peerUser(c)
	if err != nil {
		resp.Error = "could not tell who is asking: " + err.Error()
	} else if err := json.NewDecoder(bufio.NewReader(&limitedReader{c, 4096})).Decode(&req); err != nil {
		resp.Error = "bad request"
	} else {
		_ = c.SetReadDeadline(time.Time{})
		resp = e.selfService(ctx, req, who)
	}
	_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_ = json.NewEncoder(c).Encode(resp)
}

// selfService carries out one request for user.
func (e *Engine) selfService(ctx context.Context, req SelfServiceRequest, who string) SelfServiceResponse {
	var resp SelfServiceResponse
	if e.Current() == nil {
		resp.Error = "this device has nothing from the server yet"
		return resp
	}
	switch req.Action {
	case SelfServiceList:
		resp.Policies, resp.Profiles = e.SelfServiceItems()
	case SelfServiceRun:
		e.Log.Info("self service run", "policy", req.Name, "user", who)
		run, err := e.RunSelfService(ctx, req.Name, who)
		if err != nil {
			resp.Error = err.Error()
		}
		resp.Run = run
	case SelfServiceInstall, SelfServiceRemove:
		e.Log.Info("self service profile", "profile", req.Name, "action", req.Action, "user", who)
		if err := e.RequestProfile(req.Name, req.Action == SelfServiceInstall, who); err != nil {
			resp.Error = err.Error()
		} else if req.Action == SelfServiceInstall {
			resp.Message = "Installing. It takes a few seconds while the device is online."
		} else {
			resp.Message = "Removing. It takes a few seconds while the device is online."
		}
	case SelfServiceOpen:
		url, err := e.selfServiceURL(ctx, who)
		if err != nil {
			resp.Error = err.Error()
		}
		resp.URL = url
	default:
		resp.Error = "unknown action " + req.Action
	}
	return resp
}

type limitedReader struct {
	c net.Conn
	n int
}

func (l *limitedReader) Read(p []byte) (int, error) {
	if l.n <= 0 {
		return 0, errors.New("request too large")
	}
	if len(p) > l.n {
		p = p[:l.n]
	}
	n, err := l.c.Read(p)
	l.n -= n
	return n, err
}

// SendSelfService sends a request to the agent's Self Service socket.
func SendSelfService(ctx context.Context, path string, req SelfServiceRequest) (*SelfServiceResponse, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) {
			return nil, errors.New("the device management agent is not running")
		}
		return nil, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	if err := json.NewEncoder(c).Encode(req); err != nil {
		return nil, err
	}
	var resp SelfServiceResponse
	if err := json.NewDecoder(c).Decode(&resp); err != nil {
		return nil, fmt.Errorf("read agent answer: %w", err)
	}
	if resp.Error != "" {
		return &resp, errors.New(resp.Error)
	}
	return &resp, nil
}
