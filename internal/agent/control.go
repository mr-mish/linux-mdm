package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/mr-mish/linux-mdm/internal/protocol"
)

// ControlSocket is the name of the agent's local control socket in its
// state directory. Only root can use it.
const ControlSocket = "agent.sock"

// ControlRequest asks the running agent to run policies: those for a
// custom event, or with no event, those for the recurring check-in.
type ControlRequest struct {
	Event string `json:"event"`
}

// ControlResponse answers a ControlRequest.
type ControlResponse struct {
	// Queued is set when another policy was running (for example the
	// script that sent this request); the policies run after it.
	Queued bool                 `json:"queued,omitempty"`
	Runs   []protocol.PolicyRun `json:"runs,omitempty"`
	Error  string               `json:"error,omitempty"`
}

// ServeControl listens on the control socket until ctx ends.
func (e *Engine) ServeControl(ctx context.Context) error {
	path := filepath.Join(e.Dir, ControlSocket)
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	if err := os.Chmod(path, 0o600); err != nil {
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
		go e.serveControlConn(ctx, c)
	}
}

func (e *Engine) serveControlConn(ctx context.Context, c net.Conn) {
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	var req ControlRequest
	resp := ControlResponse{}
	if err := json.NewDecoder(bufio.NewReader(c)).Decode(&req); err != nil {
		resp.Error = "bad request"
	} else if e.Current() == nil {
		resp.Error = "the agent has no policies from the server yet"
	} else if e.pol.mu.TryLock() {
		trigger := protocol.TriggerCheckIn
		if req.Event != "" {
			trigger = protocol.TriggerCustom
		}
		resp.Runs = e.firePolicies(ctx, trigger, req.Event, "", nil)
		e.pol.mu.Unlock()
	} else if e.QueueEvent(req.Event) {
		resp.Queued = true
	} else {
		resp.Error = "too many queued events"
	}
	_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_ = json.NewEncoder(c).Encode(resp)
}

// SendControl asks the agent running with state directory dir to run
// policies, and waits for the answer.
func SendControl(ctx context.Context, dir string, req ControlRequest) (*ControlResponse, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", filepath.Join(dir, ControlSocket))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("the agent is not running (no control socket)")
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
	var resp ControlResponse
	if err := json.NewDecoder(c).Decode(&resp); err != nil {
		return nil, fmt.Errorf("read agent answer: %w", err)
	}
	if resp.Error != "" {
		return &resp, errors.New(resp.Error)
	}
	return &resp, nil
}
